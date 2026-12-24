//! Package-host namespace, pre-parse request size-ceiling, and client-evidence policy acceptance function over [`crate::declaration`], [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`boundary_wrappers::idempotency_primitives`], [`protocol_products::deployment_identity`], and [`protocol_products::merkle_commitment`].
#![cfg_attr(
    test,
    doc = "",
    doc = " Also cross-references [`telemetry_capture::capture`] for `#[cfg(test)]` telemetry assertions via `telemetry-capture` (`[dev-dependencies]`, `features = [\"test-support\"]`)."
)]
//!
//! Coupled: `crate::call`, `crate::port_substitute`
//!
//! This pure deterministic family-acceptance folder sits immediately above [`crate::declaration`] with zero process-boundary, family-error, or concrete/adapter dependencies (`IC-05`), its one operating-system clock read being the write-only telemetry duration measurement stated below, which no decision or return value reads.
//! It owns the single `package-host-port` pre-run DAG-fold and pre-decode receipt form-acceptance entrypoint (`accept_package_host`), verifying on-chain `bytes32` namespace binding (`PR-01`, `PR-02`), declared inner collaborator-set agreement (`IC-05`), least-authority single-use and secret-custody slot exclusion (`XA-01`), optional execution stage-idempotency key scope narrowing, pre-parse loopback request byte-ceiling bounds (`XA-01`, `PR-01`), universal Option C1 `CtMerkle512_4kV1` `Public` plaintext commitment policy (`PR-02`, `PR-09`), fail-closed client-evidence alias policy admission (`PR-02`), zero-metadata-store portable packument availability agreement (`PR-09`), and input-slot form direction before returning the computed `PackageHostAcceptedForms` or a typed `PackageHostCompositionRefusal` directly with no per-function return wrapper.
//!
//! Requirements:
//! - `IC-05@v2`
//! - `XA-01@v2`
//! - `PR-01@v2`
//! - `PR-02@v2`
//! - `PR-09@v2`
//!
//! Architectural surface and owned types:
//! - Closed refusal-reason identifier and rejected-input-form descriptor sum:
//!   - `PackageHostCompositionRefusalReason` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`):
//!     Enumerates `NamespaceBindingMismatch`, `InnerCollaboratorSetMismatch`, `DisallowedSingleUseSlotBinding`, `DisallowedIdempotencyKeyScope`, `PreParseCeilingOutsideDeclarationRange`, `PlaintextCommitmentPolicyViolation`, `UnadmittedAliasEvidencePolicy`, `InvalidInputSlotFormDirection`, `LoopbackCeilingMismatch`, `SlotCommitmentSchemeMismatch`, `SlotEvidencePolicyMismatch`, and `PackumentAvailabilityMismatch` in strictly ascending derived `Ord` and `tag` (`1_u8..=12_u8`, reserving `0_u8`) order.
//!     Exposes `ALL: [Self; 12]`, total snake-case `const fn name(self) -> &'static str` (so structured `tracing` events render refusal classifications as canonical identifiers rather than `Debug` text), distinct nonzero `const fn tag(self) -> u8`, and boundary spelling admission `try_from_name(name: &str) -> PackageHostRefusalReasonAdmissionReturn` (`Result<PackageHostCompositionRefusalReason, PackageHostUnknownRefusalReasonError>`, delegated by `TryFrom<&str>`) paired with `PackageHostUnknownRefusalReasonError { pub unrecognized_name: String }` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`).
//!   - `PackageHostRejectedInputForm` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`):
//!     Closed parameterized sum `Loopback(LoopbackRegistryFormDescriptor)`, `ClientEvidenceAlias(ClientEvidenceAliasFormDescriptor)`, and `PortablePackument(PortablePackumentFormDescriptor)` over [`crate::declaration`], exposing `const fn input_slot(self) -> PackageHostInputSlot` and `const fn wire_code(self) -> u8` so an output-direction form descriptor presented in an input slot is surfaced intact without lossy numeric or text coercion.
//! - Secret-free uniquely owned thread-safe composition refusal `PackageHostCompositionRefusal` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`, holding zero `Arc`/`Rc` handles and zero raw secret bytes, kept distinct from runtime `PackageHostError`, configuration refusals, and service-declaration refusals so pre-run DAG-fold violations fail before construction or side effects under `IC-05`), exposing `const fn reason(&self) -> PackageHostCompositionRefusalReason`:
//!   - `NamespaceBindingMismatch { declared_namespace: PackageNamespaceIdentifier, declared_namespace_id: [u8; NAMESPACE_ID_BYTE_LENGTH], expected_namespace_id: [u8; NAMESPACE_ID_BYTE_LENGTH] }` (`PR-01`, `PR-02`, `IC-05`).
//!   - `InnerCollaboratorSetMismatch { declared_inner_selections: BTreeSet<PackageHostInnerSelection>, expected_inner_selections: BTreeSet<PackageHostInnerSelection> }` (`IC-05`, verifying `declaration.fixed_inner_selections()` equals the plan's expected inner collaborator set).
//!   - `DisallowedSingleUseSlotBinding { slot: PackageHostInputSlot, offered_form: SingleUseFormDescriptor, payload_kind: SingleUsePayloadKind, secret_custody_class: Option<SecretCustodyClass> }` (`IC-05`, `XA-01`, refusing any upstream `SingleUseFormDescriptor` from [`boundary_wrappers::single_use_wrapper`] — whether carrying `SecretCustodyClass` from [`boundary_wrappers::secret_wrapper`] or a public single-use allocation such as `DeploymentIdFormDescriptor::single_use_form_descriptor` from [`protocol_products::deployment_identity`] — because read-only `package-host-port` declares `None` across every `PackageHostInputSlot`).
//!   - `DisallowedIdempotencyKeyScope { actual_scope: IdempotencyScopeKind }` (`IC-05`, `XA-01`, refusing `IdempotencyScopeKind::SagaRun`, `SagaCompensation`, and `SagaFinalizer` keys from [`boundary_wrappers::idempotency_primitives`] because a non-irreversible read-only package host runs only under `StageExecution` or `InnerFamilyCall`).
//!   - `PreParseCeilingOutsideDeclarationRange { requested_ceiling: PreParseRequestCeiling, min_declared_ceiling: PreParseRequestCeiling, max_declared_ceiling: PreParseRequestCeiling }` (`XA-01`, `PR-01`, `IC-05`).
//!   - `PlaintextCommitmentPolicyViolation { disclosure_mode: PlaintextRootDisclosureMode, commitment_scheme: CommitmentSchemeId }` (`IC-05`, `PR-02`, `PR-09`, enforcing Option C1 universal `PlaintextRootDisclosureMode::Public` and `CommitmentSchemeId::CtMerkle512_4kV1` from [`protocol_products::merkle_commitment`]).
//!   - `UnadmittedAliasEvidencePolicy { requested_policy: AliasEvidencePolicy, admitted_policies: BTreeSet<AliasEvidencePolicy> }` (`IC-05`, `PR-02`).
//!   - `InvalidInputSlotFormDirection { slot: PackageHostInputSlot, rejected_form: PackageHostRejectedInputForm }` (`IC-05`, `XA-01`, `PR-01`, `PR-02`, `PR-09`).
//!   - `LoopbackCeilingMismatch { plan_ceiling: PreParseRequestCeiling, descriptor_ceiling: PreParseRequestCeiling }` (`XA-01`, `PR-01`).
//!   - `SlotCommitmentSchemeMismatch { slot: PackageHostInputSlot, violated_relation: PackageHostCrossSlotRelation, expected_scheme: CommitmentSchemeId, actual_scheme: CommitmentSchemeId }` (`IC-05`, `PR-02`, `PR-09`).
//!   - `SlotEvidencePolicyMismatch { violated_relation: PackageHostCrossSlotRelation, plan_policy: AliasEvidencePolicy, descriptor_policy: AliasEvidencePolicy }` (`IC-05`, `PR-02`).
//!   - `PackumentAvailabilityMismatch { violated_relation: PackageHostCrossSlotRelation, plan_availability: UpstreamRegistryAvailability, descriptor_availability: UpstreamRegistryAvailability }` (`IC-05`, `PR-09`).
//! - Pure deterministic four-slot acceptance signature and computed output record:
//!   - `PackageHostAcceptanceDeps` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`): fieldless `pub struct PackageHostAcceptanceDeps;` supplying the `deps` slot of the four-slot standalone signature while holding zero unused collaborator handles because acceptance is a deterministic calculation over declarations, plan parameters, and form descriptors alone.
//!   - `PackageHostAcceptanceParams` (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`): `pub plan_params: PackageHostStagePlanParams`, `pub expected_namespace_id: [u8; NAMESPACE_ID_BYTE_LENGTH]`, `pub plaintext_disclosure_mode: PlaintextRootDisclosureMode`, and `pub expected_inner_selections: BTreeSet<PackageHostInnerSelection>`.
//!   - `PackageHostAcceptancePayload<'a>` (`Clone`, `Debug`, `PartialEq`, `Eq`): `pub declaration: &'a PackageHostMemberDeclaration` (borrowed by shared reference so pre-decode receipt checks on every inbound loopback HTTP request avoid cloning `BTreeSet` and `BTreeMap` declaration collections), `pub input_forms: PackageHostInputFormBundle`, `pub offered_single_use_forms: BTreeMap<PackageHostInputSlot, SingleUseFormDescriptor>`, and `pub stage_idempotency_key: Option<StageIdempotencyKey>`.
//!   - `PackageHostAcceptedForms` (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`): `pub member_identifier: PackageHostIdentifier`, `pub operation_kind: PackageHostOperationKind`, `pub active_input_slot: PackageHostInputSlot`, `pub active_output_slot: PackageHostOutputSlot`, `pub output_forms: PackageHostOutputFormBundle`, `pub output_inheritances: BTreeSet<PackageHostOutputInheritance>`, `pub verified_relations: BTreeSet<PackageHostCrossSlotRelation>`, `pub fixed_inner_selections: BTreeSet<PackageHostInnerSelection>`, `pub effect_posture: PackageHostEffectPosture`, `pub crash_repetition: PackageHostCrashRepetition`, and `pub admitted_execution_key: Option<ExecutionStageIdempotencyKey>`.
//!   - Direct family-acceptance return alias `pub type PackageHostAcceptanceReturn = Result<PackageHostAcceptedForms, PackageHostCompositionRefusal>;` (carrying zero per-function `*SuccessReturn` or `*ErrorReturn` wrapper), function-pointer alias `pub type AcceptPackageHostFn = for<'a> fn(&PackageHostAcceptanceDeps, PackageHostAcceptanceParams, PackageHostAcceptancePayload<'a>) -> PackageHostAcceptanceReturn;`, and primary entrypoint `pub fn accept_package_host(deps: &PackageHostAcceptanceDeps, params: PackageHostAcceptanceParams, payload: PackageHostAcceptancePayload<'_>) -> PackageHostAcceptanceReturn`.
//!   - Direct workspace `tracing` instrumentation: `accept_package_host` runs inside a `tracing` span carrying `member = payload.declaration.identifier().name()`, `operation_kind = params.plan_params.operation_kind.name()`, and `execution_scope` (`"pre_fold"` when `payload.stage_idempotency_key` is `None`, or `key.scope_kind().name()` when `Some`), emitting a structured secret-free event recording `accepted = true` with canonical `active_input_slot.name()` and `active_output_slot.name()` spellings or `accepted = false` with `refusal.reason().name()`.
//!     The span is `"package_host_port.accept_package_host"` and the events are `"package_host_forms_accepted"` and `"package_host_forms_refused"`; each event carries `duration_millis`, the call's elapsed time by `std::time::Instant` under `#[cfg(not(target_arch = "wasm32"))]` and `0_u64` on `wasm32`, a write-only telemetry measurement.
//!     The `"package_host_forms_refused"` event of a `PreParseCeilingOutsideDeclarationRange` refusal also carries `setting = "package_host.pre_parse_request_ceiling_bytes"`, naming the setting that governed the reached bound.
//! - Behind `#[cfg(any(test, feature = "test-support"))]`:
//!   - Owned-struct builders covering every struct in `interface.rs` and the standalone function mock: `PackageHostAcceptanceDepsOverrides` + `build_package_host_acceptance_deps`, `PackageHostAcceptanceParamsOverrides` + `build_package_host_acceptance_params`, `PackageHostAcceptancePayloadOverrides` + `build_package_host_acceptance_payload` (taking the handed borrow `declaration: &'a PackageHostMemberDeclaration` ahead of `overrides`), `PackageHostAcceptedFormsOverrides` + `build_package_host_accepted_forms`, `PackageHostUnknownRefusalReasonErrorOverrides` + `build_package_host_unknown_refusal_reason_error`, and `mock_accept_package_host` conforming to `AcceptPackageHostFn`, defaulting all plan, declaration, and slot-form fields through the builders of [`crate::declaration`].
//!
//! Branches (`PackageHostCompositionRefusalReason`, `PackageHostRejectedInputForm`, `PackageHostAcceptanceDeps`, `PackageHostAcceptanceParams`, and `PackageHostAcceptedForms` canonical `Ord` and `ALL` ordering):
//! - `BRANCH-CLOSED-SET-ORDER`:
//!   Condition: `PackageHostCompositionRefusalReason::ALL` is inspected across adjacent pairs and `BTreeSet` insertion, and distinct variants and single-field variations of `PackageHostRejectedInputForm`, `PackageHostAcceptanceDeps`, `PackageHostAcceptanceParams`, and `PackageHostAcceptedForms` are compared via `PartialOrd` and `Ord`.
//!   Decision: derived `Ord` ranks `PackageHostCompositionRefusalReason::ALL` in strictly ascending declaration and nonzero `tag` (`1_u8..=12_u8`) order and orders `PackageHostRejectedInputForm` and the ordered structs deterministically by variant then fields in declared order.
//!   Dependency: `Ord::cmp` and `PackageHostCompositionRefusalReason::tag`.
//!   Outcome: `ALL` and `BTreeSet` iteration orders match identically with strictly ascending nonzero tags and deterministic total ordering.
//!
//! Branches (`PackageHostCompositionRefusalReason::name`, `tag`, `try_from_name`, and `PackageHostRejectedInputForm::input_slot` / `wire_code`):
//! - `BRANCH-REFUSAL-REASON-SPELLING-AND-TAG`:
//!   Condition: `self` is any closed `PackageHostCompositionRefusalReason` variant in `PackageHostCompositionRefusalReason::ALL`.
//!   Decision: exhaustive `match` maps each of the `12` variants to its distinct lowercase snake-case `&'static str` spelling and distinct nonzero `u8` tag in `1_u8..=12_u8`.
//!   Dependency: none.
//!   Outcome: returns the variant's distinct static spelling from `name(self)` and distinct nonzero `u8` tag from `tag(self)`.
//! - `BRANCH-REFUSAL-REASON-ADMIT-KNOWN-NAME`:
//!   Condition: boundary `name` matches one canonical spelling in `PackageHostCompositionRefusalReason::ALL`.
//!   Decision: total scan over `PackageHostCompositionRefusalReason::ALL` selects the unique variant owning `name` (delegated identically by `TryFrom<&str>`).
//!   Dependency: `PackageHostCompositionRefusalReason::name`.
//!   Outcome: returns `Ok(variant)`.
//! - `BRANCH-REFUSAL-REASON-REFUSE-UNKNOWN-NAME`:
//!   Condition: boundary `name` matches no spelling in `PackageHostCompositionRefusalReason::ALL`.
//!   Decision: spelling scan exhausts `PackageHostCompositionRefusalReason::ALL` without match and fails closed.
//!   Dependency: `PackageHostCompositionRefusalReason::name`.
//!   Outcome: returns `Err(PackageHostUnknownRefusalReasonError { unrecognized_name: name.to_owned() })`.
//! - `BRANCH-REJECTED-INPUT-FORM-PROJECTIONS`:
//!   Condition: `self` is `PackageHostRejectedInputForm::Loopback(descriptor)`, `ClientEvidenceAlias(descriptor)`, or `PortablePackument(descriptor)`.
//!   Decision: exhaustive `match` projects `Loopback` onto `PackageHostInputSlot::LoopbackInboundRequest`, `ClientEvidenceAlias` onto `PackageHostInputSlot::AliasLookupQuery`, and `PortablePackument` onto `PackageHostInputSlot::PackumentSynthesisInput`, and delegates `wire_code(self)` to the inner descriptor's `wire_code()` from [`crate::declaration`].
//!   Dependency: `LoopbackRegistryFormDescriptor::wire_code`, `ClientEvidenceAliasFormDescriptor::wire_code`, and `PortablePackumentFormDescriptor::wire_code` from [`crate::declaration`].
//!   Outcome: returns the corresponding `PackageHostInputSlot` and nonzero `u8` descriptor wire code.
//!
//! Branches (`accept_package_host` — declaration, boundary-policy, and plan-parameter checks):
//! Capture verification, for every branch under this heading: `#[cfg(test)]` tests assert the span, the event, and its fields exclusively through `telemetry_capture::capture::arm`, targeting `"package_host_port::acceptance"` with a bounded `max_records` and zero local subscriber or harness.
//! - `BRANCH-REFUSE-NAMESPACE-BINDING-MISMATCH@v2`:
//!   Condition: `params.expected_namespace_id == [0_u8; NAMESPACE_ID_BYTE_LENGTH]` or `params.expected_namespace_id != payload.declaration.namespace().namespace_id_bytes32()`.
//!   Decision: refuses all-zero uninitialized or mismatched `bytes32` on-chain `AliasRecord` namespace binding ahead of slot-form evaluation (`PR-01`, `PR-02`, `IC-05`) and emits a structured `tracing` refusal event naming `refusal.reason().name()`.
//!   Dependency: `PackageHostMemberDeclaration::namespace` and `PackageNamespaceIdentifier::namespace_id_bytes32` from [`crate::declaration`], `PackageHostCompositionRefusalReason::name`, and `tracing`.
//!   Outcome: returns `Err(PackageHostCompositionRefusal::NamespaceBindingMismatch { declared_namespace, declared_namespace_id, expected_namespace_id })`.
//! - `BRANCH-REFUSE-INNER-COLLABORATOR-SET-MISMATCH@v2`:
//!   Condition: namespace binding matches, and `&params.expected_inner_selections != payload.declaration.fixed_inner_selections()`.
//!   Decision: enforces `IC-05` collaborator-set admission (`declaration.fixed_inner_selections() == &params.expected_inner_selections`) so unexpected or omitted inner family selections fail closed before construction or side effects.
//!   Dependency: `PackageHostMemberDeclaration::fixed_inner_selections` from [`crate::declaration`], `PackageHostCompositionRefusalReason::name`, and `tracing`.
//!   Outcome: returns `Err(PackageHostCompositionRefusal::InnerCollaboratorSetMismatch { declared_inner_selections, expected_inner_selections })`.
//! - `BRANCH-REFUSE-SINGLE-USE-OR-SECRET-SLOT-BINDING@v2`:
//!   Condition: namespace binding and collaborator set match, and `payload.offered_single_use_forms` contains at least one `(slot, offered_form)` entry (evaluated in deterministic ascending `PackageHostInputSlot` `BTreeMap` order) disagreeing with `None` in `payload.declaration.declared_single_use_slot_forms()` and `PackageHostInputSlot::single_use_form_descriptor`.
//!   Decision: inspects `offered_form.payload_kind()` from [`boundary_wrappers::single_use_wrapper`] and `offered_form.custody_class()` (`Option<SecretCustodyClass>` from [`boundary_wrappers::secret_wrapper`]) on the first offending `PackageHostInputSlot` without reading secret or public payload bytes, refusing both secret-backed (`CustodyProtected` / `MemoryOnly`) and public (`DeploymentIdFormDescriptor::single_use_form_descriptor` from [`protocol_products::deployment_identity`]) single-use bindings (`IC-05`, `XA-01`).
//!   Dependency: `PackageHostMemberDeclaration::declared_single_use_slot_forms` and `PackageHostInputSlot::single_use_form_descriptor` from [`crate::declaration`], `SingleUseFormDescriptor::payload_kind` and `SingleUseFormDescriptor::custody_class` from [`boundary_wrappers::single_use_wrapper`] over [`boundary_wrappers::secret_wrapper`], `PackageHostCompositionRefusalReason::name`, and `tracing`.
//!   Outcome: returns `Err(PackageHostCompositionRefusal::DisallowedSingleUseSlotBinding { slot, offered_form, payload_kind, secret_custody_class })`.
//! - `BRANCH-REFUSE-DISALLOWED-IDEMPOTENCY-KEY-SCOPE@v2`:
//!   Condition: namespace, collaborator, and single-use checks pass, and `payload.stage_idempotency_key` is `Some(stage_key)` whose `stage_key.into_narrowing()` yields `StageIdempotencyKeyNarrowing::SagaRun(saga_key)` or yields `StageIdempotencyKeyNarrowing::Execution(execution_key)` with `!payload.declaration.admits_execution_key(&execution_key)` (`SagaCompensation` or `SagaFinalizer`).
//!   Decision: narrows `stage_key` via one exhaustive `match` on `StageIdempotencyKeyNarrowing` from [`boundary_wrappers::idempotency_primitives`] and refuses root-saga, compensation, and finalizer key scopes because a read-only non-irreversible package host executes only under `StageExecution` or `InnerFamilyCall` (`IC-05`, `XA-01`).
//!   Dependency: `StageIdempotencyKey::into_narrowing`, `StageIdempotencyKey::scope_kind`, and `ExecutionStageIdempotencyKey::scope_kind` from [`boundary_wrappers::idempotency_primitives`], `PackageHostMemberDeclaration::admits_execution_key` from [`crate::declaration`], `PackageHostCompositionRefusalReason::name`, and `tracing`.
//!   Outcome: returns `Err(PackageHostCompositionRefusal::DisallowedIdempotencyKeyScope { actual_scope })`.
//! - `BRANCH-REFUSE-PRE-PARSE-CEILING-OUTSIDE-DECLARATION-RANGE@v2`:
//!   Condition: preceding checks pass, and `params.plan_params.pre_parse_ceiling < payload.declaration.min_pre_parse_ceiling()` or `params.plan_params.pre_parse_ceiling > payload.declaration.max_pre_parse_ceiling()`.
//!   Decision: refuses stage plan parameters requesting a pre-parse loopback HTTP request byte ceiling outside `[min_pre_parse_ceiling, max_pre_parse_ceiling]` (`XA-01`, `PR-01`, `IC-05`) and emits a structured `tracing` refusal event naming `refusal.reason().name()` and `setting = "package_host.pre_parse_request_ceiling_bytes"`.
//!   Dependency: `PackageHostMemberDeclaration::min_pre_parse_ceiling`, `PackageHostMemberDeclaration::max_pre_parse_ceiling`, and `Ord::cmp` on `PreParseRequestCeiling` from [`crate::declaration`], `PackageHostCompositionRefusalReason::name`, and `tracing`.
//!   Outcome: returns `Err(PackageHostCompositionRefusal::PreParseCeilingOutsideDeclarationRange { requested_ceiling, min_declared_ceiling, max_declared_ceiling })`.
//! - `BRANCH-REFUSE-PLAINTEXT-COMMITMENT-POLICY-VIOLATION@v2`:
//!   Condition: preceding checks pass, and exhaustive `match` over `params.plaintext_disclosure_mode` (`PlaintextRootDisclosureMode::Public` versus `PlaintextRootDisclosureMode::Keyed | PlaintextRootDisclosureMode::Absent`) or `params.plan_params.commitment_scheme` (`CommitmentSchemeId::CtMerkle512_4kV1` versus `CommitmentSchemeId::Blake3Bao1k`, checked against `payload.declaration.accepted_commitment_schemes()` and `payload.declaration.accepted_deployment_id_forms()`) finds a non-`Public` disclosure mode or non-`CtMerkle512_4kV1` commitment scheme.
//!   Decision: enforces Option C1 universal `64`-byte `CtMerkle512_4kV1` `PlaintextRootDisclosureMode::Public` commitments across package-host `asset_root` alias resolution and portable packument synthesis (`IC-05`, `PR-02`, `PR-09`).
//!   Dependency: `PackageHostMemberDeclaration::accepted_commitment_schemes` and `PackageHostMemberDeclaration::accepted_deployment_id_forms` from [`crate::declaration`], `CommitmentSchemeId` and `PlaintextRootDisclosureMode` from [`protocol_products::merkle_commitment`], `DeploymentIdFormDescriptor` from [`protocol_products::deployment_identity`], `PackageHostCompositionRefusalReason::name`, and `tracing`.
//!   Outcome: returns `Err(PackageHostCompositionRefusal::PlaintextCommitmentPolicyViolation { disclosure_mode: params.plaintext_disclosure_mode, commitment_scheme: params.plan_params.commitment_scheme })`.
//! - `BRANCH-REFUSE-UNADMITTED-EVIDENCE-POLICY@v2`:
//!   Condition: preceding checks pass, and `!payload.declaration.admitted_evidence_policies().contains(&params.plan_params.evidence_policy)`.
//!   Decision: refuses stage plan parameters requesting an `AliasEvidencePolicy` not admitted by `payload.declaration.admitted_evidence_policies()` (`IC-05`, `PR-02`).
//!   Dependency: `PackageHostMemberDeclaration::admitted_evidence_policies` from [`crate::declaration`], `PackageHostCompositionRefusalReason::name`, and `tracing`.
//!   Outcome: returns `Err(PackageHostCompositionRefusal::UnadmittedAliasEvidencePolicy { requested_policy: params.plan_params.evidence_policy, admitted_policies: payload.declaration.admitted_evidence_policies().clone() })`.
//!
//! Branches (`accept_package_host` — input-slot form direction, cross-slot descriptor relations, and computed output forms):
//! Capture verification, for every branch under this heading: `#[cfg(test)]` tests assert the span, the event, and its fields exclusively through `telemetry_capture::capture::arm`, targeting `"package_host_port::acceptance"` with a bounded `max_records` and zero local subscriber or harness.
//! - `BRANCH-REFUSE-INVALID-INPUT-SLOT-DIRECTION@v2`:
//!   Condition: declaration, boundary-policy, and plan-parameter checks pass, and exhaustive `match` over `payload.input_forms.loopback_request`, `payload.input_forms.alias_lookup`, and `payload.input_forms.packument_input` (in ascending `PackageHostInputSlot` order) finds `LoopbackRegistryFormDescriptor::OutboundResponse { .. }`, `ClientEvidenceAliasFormDescriptor::ResolutionRecord { .. }`, or `PortablePackumentFormDescriptor::AssembledPackument { .. }`.
//!   Decision: wraps the offending output-direction descriptor in `PackageHostRejectedInputForm` and refuses the slot before receipt decoding (`IC-05`, `XA-01`, `PR-01`, `PR-02`, `PR-09`).
//!   Dependency: `PackageHostRejectedInputForm::input_slot`, `PackageHostCompositionRefusalReason::name`, and `tracing`.
//!   Outcome: returns `Err(PackageHostCompositionRefusal::InvalidInputSlotFormDirection { slot, rejected_form })`.
//! - `BRANCH-REFUSE-LOOPBACK-CEILING-MISMATCH@v2`:
//!   Condition: all three input slots carry input-direction descriptors (`InboundRequest`, `LookupQuery`, `SynthesisInput`), and `InboundRequest.pre_parse_ceiling != params.plan_params.pre_parse_ceiling`.
//!   Decision: refuses pre-parse byte-ceiling disagreement between `LoopbackInboundRequest` and `params.plan_params.pre_parse_ceiling` (`XA-01`, `PR-01`).
//!   Dependency: `PartialEq::eq` on `PreParseRequestCeiling` from [`crate::declaration`], `PackageHostCompositionRefusalReason::name`, and `tracing`.
//!   Outcome: returns `Err(PackageHostCompositionRefusal::LoopbackCeilingMismatch { plan_ceiling: params.plan_params.pre_parse_ceiling, descriptor_ceiling })`.
//! - `BRANCH-REFUSE-SLOT-COMMITMENT-SCHEME-MISMATCH@v2`:
//!   Condition: input directions and loopback ceiling match, and `LookupQuery.commitment_scheme != params.plan_params.commitment_scheme` (checked first on `PackageHostInputSlot::AliasLookupQuery`) or `SynthesisInput.commitment_scheme != params.plan_params.commitment_scheme` (on `PackageHostInputSlot::PackumentSynthesisInput`).
//!   Decision: enforces `PackageHostCrossSlotRelation::PlaintextCtMerkle512CommitmentAgreement` across `AliasLookupQuery`, `PackumentSynthesisInput`, and `params.plan_params.commitment_scheme` (`IC-05`, `PR-02`, `PR-09`).
//!   Dependency: `PartialEq::eq` on `CommitmentSchemeId` from [`protocol_products::merkle_commitment`], `PackageHostCompositionRefusalReason::name`, and `tracing`.
//!   Outcome: returns `Err(PackageHostCompositionRefusal::SlotCommitmentSchemeMismatch { slot, violated_relation: PackageHostCrossSlotRelation::PlaintextCtMerkle512CommitmentAgreement, expected_scheme: params.plan_params.commitment_scheme, actual_scheme })`.
//! - `BRANCH-REFUSE-SLOT-EVIDENCE-POLICY-MISMATCH@v2`:
//!   Condition: input directions, loopback ceiling, and slot commitment schemes match, and `LookupQuery.evidence_policy != params.plan_params.evidence_policy`.
//!   Decision: enforces `PackageHostCrossSlotRelation::EvidencePolicyAgreement` between `AliasLookupQuery` and `params.plan_params.evidence_policy` so receipt checks never decode under a mismatched client-evidence policy (`IC-05`, `PR-02`).
//!   Dependency: `PartialEq::eq` on `AliasEvidencePolicy` from [`crate::declaration`], `PackageHostCompositionRefusalReason::name`, and `tracing`.
//!   Outcome: returns `Err(PackageHostCompositionRefusal::SlotEvidencePolicyMismatch { violated_relation: PackageHostCrossSlotRelation::EvidencePolicyAgreement, plan_policy: params.plan_params.evidence_policy, descriptor_policy })`.
//! - `BRANCH-REFUSE-PACKUMENT-AVAILABILITY-MISMATCH@v2`:
//!   Condition: preceding checks pass, and `SynthesisInput.upstream_availability != params.plan_params.upstream_availability`.
//!   Decision: enforces `PackageHostCrossSlotRelation::ZeroMetadataStorePortabilityAgreement` between `PackumentSynthesisInput` and `params.plan_params.upstream_availability` so online dangling-`dist-tags` refusal (`Available`) and outage best-effort `dist-tags` pruning (`Outage`) stay aligned (`IC-05`, `PR-09`).
//!   Dependency: `PartialEq::eq` on `UpstreamRegistryAvailability` from [`crate::declaration`], `PackageHostCompositionRefusalReason::name`, and `tracing`.
//!   Outcome: returns `Err(PackageHostCompositionRefusal::PackumentAvailabilityMismatch { violated_relation: PackageHostCrossSlotRelation::ZeroMetadataStorePortabilityAgreement, plan_availability: params.plan_params.upstream_availability, descriptor_availability })`.
//! - `BRANCH-ACCEPT-SERVE-LOOPBACK-REQUEST@v2`:
//!   Condition: all declaration, boundary-policy, plan-parameter, input-direction, and cross-slot relation checks pass, and `params.plan_params.operation_kind == PackageHostOperationKind::ServeLoopbackRequest`.
//!   Decision: selects `(PackageHostInputSlot::LoopbackInboundRequest, PackageHostOutputSlot::LoopbackOutboundResponse)` via exhaustive `match` on `PackageHostOperationKind`, computes `PackageHostOutputFormBundle` inheriting `(namespace, authority_scope)` into `OutboundResponse`, `(namespace, evidence_policy, commitment_scheme, deployment_id_form)` into `ResolutionRecord`, and `(namespace, metadata_store_policy, dist_tags_trust, upstream_availability, commitment_scheme, deployment_id_form)` into `AssembledPackument`, attaches `declaration`'s inheritances, cross-slot relations, inner selections, `ReadOnlyNonIrreversible` posture, `SafeReadOnlyRepeatable` crash repetition, and optional narrowed `ExecutionStageIdempotencyKey`, and emits a structured `tracing` acceptance event (`IC-05`, `XA-01`, `PR-01`).
//!   Dependency: `PackageHostMemberDeclaration` accessors, `PackageHostInputSlot::name`, and `PackageHostOutputSlot::name` from [`crate::declaration`], and `tracing`.
//!   Outcome: returns `Ok(PackageHostAcceptedForms)` with `active_input_slot == PackageHostInputSlot::LoopbackInboundRequest` and `active_output_slot == PackageHostOutputSlot::LoopbackOutboundResponse`.
//! - `BRANCH-ACCEPT-RESOLVE-CLIENT-EVIDENCE-ALIAS@v2`:
//!   Condition: all declaration, boundary-policy, plan-parameter, input-direction, and cross-slot relation checks pass, and `params.plan_params.operation_kind == PackageHostOperationKind::ResolveClientEvidenceAlias`.
//!   Decision: selects `(PackageHostInputSlot::AliasLookupQuery, PackageHostOutputSlot::AliasResolutionRecord)` via exhaustive `match` on `PackageHostOperationKind`, computes `PackageHostOutputFormBundle` under universal Option C1 `CtMerkle512_4kV1` `Public` commitment policy and admitted `AliasEvidencePolicy`, attaches `declaration` metadata and optional narrowed `ExecutionStageIdempotencyKey`, and emits a structured `tracing` acceptance event (`IC-05`, `XA-01`, `PR-02`).
//!   Dependency: `PackageHostMemberDeclaration` accessors, `PackageHostInputSlot::name`, and `PackageHostOutputSlot::name` from [`crate::declaration`], and `tracing`.
//!   Outcome: returns `Ok(PackageHostAcceptedForms)` with `active_input_slot == PackageHostInputSlot::AliasLookupQuery` and `active_output_slot == PackageHostOutputSlot::AliasResolutionRecord`.
//! - `BRANCH-ACCEPT-SYNTHESIZE-PORTABLE-PACKUMENT@v2`:
//!   Condition: all declaration, boundary-policy, plan-parameter, input-direction, and cross-slot relation checks pass, and `params.plan_params.operation_kind == PackageHostOperationKind::SynthesizePortablePackument` (across both `UpstreamRegistryAvailability::Available` and `UpstreamRegistryAvailability::Outage`).
//!   Decision: selects `(PackageHostInputSlot::PackumentSynthesisInput, PackageHostOutputSlot::AssembledPortablePackument)` via exhaustive `match` on `PackageHostOperationKind`, computes `PackageHostOutputFormBundle` preserving `ZeroLocalMetadataStore`, `BestEffortMutableSourceState`, and `upstream_availability`, attaches `declaration` metadata and optional narrowed `ExecutionStageIdempotencyKey`, and emits a structured `tracing` acceptance event (`IC-05`, `XA-01`, `PR-09`).
//!   Dependency: `PackageHostMemberDeclaration` accessors, `PackageHostInputSlot::name`, and `PackageHostOutputSlot::name` from [`crate::declaration`], and `tracing`.
//!   Outcome: returns `Ok(PackageHostAcceptedForms)` with `active_input_slot == PackageHostInputSlot::PackumentSynthesisInput` and `active_output_slot == PackageHostOutputSlot::AssembledPortablePackument`.
//!
//! Branches (`PackageHostCompositionRefusal::reason`, `std::fmt::Display`, and `std::error::Error::source`, plus `PackageHostUnknownRefusalReasonError` `Display` / `Error::source`):
//! - `BRANCH-COMPOSITION-REFUSAL-REASON-MAPPING`:
//!   Condition: `self` is any of the `12` closed `PackageHostCompositionRefusal` variants.
//!   Decision: exhaustive `match` maps each refusal variant to its corresponding `PackageHostCompositionRefusalReason` identifier.
//!   Dependency: none.
//!   Outcome: returns the matching `PackageHostCompositionRefusalReason`.
//! - `BRANCH-COMPOSITION-REFUSAL-DISPLAY-SECRET-FREE`:
//!   Condition: any `PackageHostCompositionRefusal` variant is formatted via `std::fmt::Display`.
//!   Decision: exhaustive `match` formats `self.reason().name()`, canonical identifier `.name()` spellings, `PreParseRequestCeiling::max_bytes`, lowercase hex `32`-byte namespace tags, deterministic ascending `BTreeSet` member spellings, `PackageHostRejectedInputForm::wire_code`, and `SingleUseFormDescriptor`'s form-descriptor-only `Display` plus optional `SecretCustodyClass::name` with zero raw secret bytes.
//!   Dependency: `PackageHostCompositionRefusal::reason`, `PackageHostCompositionRefusalReason::name`, `<Identifier>::name` and `PreParseRequestCeiling::max_bytes` from [`crate::declaration`], `SingleUseFormDescriptor::fmt` and `SingleUsePayloadKind::name` from [`boundary_wrappers::single_use_wrapper`], `SecretCustodyClass::name` from [`boundary_wrappers::secret_wrapper`], `IdempotencyScopeKind::name` from [`boundary_wrappers::idempotency_primitives`], `PlaintextRootDisclosureMode::name` and `CommitmentSchemeId::name` from [`protocol_products::merkle_commitment`], and `std::fmt::Formatter`.
//!   Outcome: writes a deterministic, secret-free composition-refusal message and returns `std::fmt::Result`.
//! - `BRANCH-COMPOSITION-REFUSAL-ERROR-SOURCE-NONE`:
//!   Condition: `std::error::Error::source` is queried on any `PackageHostCompositionRefusal` variant.
//!   Decision: exhaustive `match` reports zero underlying callee error source because every composition refusal originates directly in `accept_package_host`.
//!   Dependency: none.
//!   Outcome: returns `None`.
//! - `BRANCH-UNKNOWN-REASON-ERROR-DISPLAY-AND-SOURCE`:
//!   Condition: `PackageHostUnknownRefusalReasonError` is formatted via `std::fmt::Display` or queried via `std::error::Error::source`.
//!   Decision: renders `self.unrecognized_name` in a secret-free unrecognized-spelling diagnostic message on `Display` and reports zero underlying error source on `Error::source`.
//!   Dependency: `std::fmt::Formatter`.
//!   Outcome: writes the diagnostic message returning `std::fmt::Result` on `Display` and returns `None` on `Error::source`.

mod checks;
mod error;
mod evaluate;
mod interface;

#[cfg(any(test, feature = "test-support"))]
mod mock;

#[cfg(test)]
mod test_accepted_operations;
#[cfg(test)]
mod test_identifiers_and_refusals;
#[cfg(test)]
mod test_policy_refusals;
#[cfg(test)]
mod test_slots_and_acceptance;
#[cfg(test)]
mod test_telemetry_harness;

pub use evaluate::accept_package_host;
pub use interface::{
    AcceptPackageHostFn, PackageHostAcceptanceDeps, PackageHostAcceptanceParams,
    PackageHostAcceptancePayload, PackageHostAcceptanceReturn, PackageHostAcceptedForms,
    PackageHostCompositionRefusal, PackageHostCompositionRefusalReason,
    PackageHostRefusalReasonAdmissionReturn, PackageHostRejectedInputForm,
    PackageHostUnknownRefusalReasonError,
};

#[cfg(any(test, feature = "test-support"))]
pub use mock::{
    PackageHostAcceptanceDepsOverrides, PackageHostAcceptanceParamsOverrides,
    PackageHostAcceptancePayloadOverrides, PackageHostAcceptedFormsOverrides,
    PackageHostUnknownRefusalReasonErrorOverrides, build_package_host_acceptance_deps,
    build_package_host_acceptance_params, build_package_host_acceptance_payload,
    build_package_host_accepted_forms, build_package_host_unknown_refusal_reason_error,
    mock_accept_package_host,
};
