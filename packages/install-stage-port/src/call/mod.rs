//! Single `install-stage-port` family call entrypoint supporting `Fresh` and `ResumeByKey` envelopes plus `test-support` producer and consumer contract runners (`SI-01` to `SI-20`, `IC-01` to `IC-08`).
//!
//! Cross-references [`crate::declaration`], [`crate::error`], [`crate::port`], [`crate::acceptance`], [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`boundary_wrappers::idempotency_primitives`], [`protocol_products::deployment_identity`], [`protocol_products::piece_geometry`], [`protocol_products::merkle_commitment`], [`protocol_products::key_commitment`], [`protocol_products::swarm_locators`], [`protocol_products::credential_forms`], [`protocol_products::capsule_and_key_forms`], [`protocol_products::envelope_and_pop_forms`], [`protocol_products::delivery_statements`], [`protocol_products::intent_and_voucher_forms`], and [`protocol_products::compatibility_suite`].
#![cfg_attr(
    test,
    doc = "",
    doc = " Also cross-references [`telemetry_capture::capture`] for `#[cfg(test)]` telemetry assertions via `telemetry-capture` (`[dev-dependencies]`, `features = [\"test-support\"]`)."
)]
//!
//! This family-call folder is the sole runtime entry into `install-stage-port`; callers never receive a concrete or adapter handle and interact exclusively through `call_install_stage`, typed boundary objects, and `Result<InstallStageOutput, InstallStageError>` returned directly inside `InstallStageCallFuture<'a>` with zero per-function return wrapper, zero concrete or adapter dependencies, zero process-boundary dependencies (zero direct OS clock, filesystem, or entropy calls other than the `std::time::Instant` read that times the outcome event), zero `port_substitute` surface, and zero mock variants on `InstallStageIdentifier`.
//! Both onboarding entry surfaces (`OnboardingEntrySurface::VsCodeExtension` per `SI-01` and `postinstall`-free `OnboardingEntrySurface::NpmBootstrap` per `SI-02`) and all four control surfaces (`Cli`, `DesktopTauri`, `VsCodeExtension`, `DaemonIpc` per `SI-16`, `IC-01`, `IC-04`, `IC-08`) invoke clean-machine install, idempotent reinstall, interrupted-install resume, six-store-root migration, repair, signed atomic update, reversible redirect, and state-preserving uninstall through `call_install_stage`.
//! Every invocation executes inside a `"install_stage_call"` `tracing` span carrying the run key (`correlation_id` as lowercase hex, beside `execution_scope_kind` and `issued_at_unix_millis`), the stage identifier (`stage_identity_digest` as lowercase hex), and the member identifier (`member_id`), alongside `operation` and `invocation_kind`.
//! `tracing::Instrument` attaches that span to the future that awaits `IInstallStagePort::invoke`, holding no span-entry guard across `.await` so the returned future stays `Send`.
//! Each exit emits exactly one outcome event in that span, `"install_stage_call completed"` on `Ok` or `"install_stage_call failed"` on `Err`, carrying `duration_micros` and rendering only identifiers and form descriptors with zero raw secret bytes.
//! `duration_micros` is the call's elapsed time by `std::time::Instant` under `#[cfg(not(target_arch = "wasm32"))]` and `0_u64` on `wasm32`.
//! The error event carries `disposition`, `safe_recovery_action`, `refusal_detail`, `has_member_source`, and `unconsumed_input_forms`, with `expected_slot` on `ReceiptFormRefusal` and `observed_fact_kind` on `ReplayedFailure`; a member-source error renders `refusal_detail = "member_source"`, and the source's own `Display` text is never emitted.
//! `call_install_stage` sets no deadline, retry, bound, or lease, and none of its family refusal details reports a reached bound or a lapsed lease, so it emits no setting event.
//! On `Fresh` envelopes, `call_install_stage` verifies member registration, checks `OnboardingSecretInput` `SingleUseWrapper` form-descriptor parity without reading raw secret bytes, and runs `deps.admit_composition` over the member's static declaration, admitted plan parameters, and projected `InstallStageInputForms` ahead of `IInstallStagePort::invoke`, returning all unconsumed single-use onboarding inputs intact by move inside `InstallStageError` on any refusal; on `ResumeByKey` envelopes, it dispatches directly to the registered member's `IInstallStagePort::invoke` because in-flight single-use inputs are already held in durable store custody.
//!
//! Requirements:
//! - `SI-01@v2`
//! - `SI-02@v2`
//! - `SI-03@v2`
//! - `SI-04@v2`
//! - `SI-05@v2`
//! - `SI-06@v2`
//! - `SI-07@v2`
//! - `SI-08@v2`
//! - `SI-09@v2`
//! - `SI-10@v2`
//! - `SI-11@v2`
//! - `SI-12@v2`
//! - `SI-13@v2`
//! - `SI-14@v2`
//! - `SI-15@v2`
//! - `SI-16@v2`
//! - `SI-17@v2`
//! - `SI-18@v2`
//! - `SI-19@v2`
//! - `SI-20@v2`
//! - `IC-01@v2`
//! - `IC-02@v2`
//! - `IC-03@v2`
//! - `IC-04@v2`
//! - `IC-05@v2`
//! - `IC-06@v2`
//! - `IC-07@v2`
//! - `IC-08@v2`
//!
//! Coupled: `crate::reconcile`
//!
//! Architectural surface and owned types (with zero production `Default` implementations, zero `Arc` or `Rc` shared ownership on move-only single-use payloads, zero concrete or vendor types, and zero shared prefix or suffix across any closed enum's variants):
//! - Production family-call dependencies, parameters, and entrypoint:
//!   - `InstallStageRegisteredMember<'a>` (`Clone`, `Copy`, secret-free `Debug`): `{ pub declaration: &'a InstallStageMemberDeclaration, pub port: &'a dyn IInstallStagePort }` pairing a member's static declaration from [`crate::declaration`] with its dynamically dispatchable port handle from [`crate::port`]. Because `InstallStageIdentifier` carries one declared production variant (`Coordinator`), `declaration.member_id()` agrees with the map key unconditionally without introducing an unreachable identifier-mismatch branch.
//!   - `InstallStageCallDeps<'a>` (`Clone`, secret-free `Debug`): `{ pub members: BTreeMap<InstallStageIdentifier, InstallStageRegisteredMember<'a>>, pub admit_composition: AdmitInstallStageCompositionFn }` holding only collaborators invoked on branches of `call_install_stage`: constructed port members keyed in canonical `BTreeMap` order by `InstallStageIdentifier` and the family's receipt acceptance function (`AdmitInstallStageCompositionFn` from [`crate::acceptance`]).
//!   - `InstallStageCallParams` (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`): `{ pub identifier: InstallStageIdentifier, pub acceptance_plan_params: InstallStageAcceptancePlanParams }` carrying the selected `InstallStageIdentifier` alongside the admitted `InstallStageAcceptancePlanParams` (`stage_params`, `wired_inner_families`, and `finality_ordering`) from [`crate::acceptance`].
//!   - Payload reuse: `call_install_stage` consumes `InstallStagePortPayload` from [`crate::port`] directly (carrying narrowed non-`SagaRun` `ExecutionStageIdempotencyKey`, optional reclaimed `FencingToken`, and `InstallStageInvocationEnvelope::Fresh` or `InstallStageInvocationEnvelope::ResumeByKey`), avoiding duplicate payload wrappers and delegating inspection and by-move single-use input recovery to `InstallStagePortPayload::invocation_kind` and `InstallStagePortPayload::into_unconsumed_inputs`.
//!   - Named function pointer alias and sole family call entrypoint (returning `InstallStageCallFuture<'a>` over `Result<InstallStageOutput, InstallStageError>` directly with zero per-function return wrapper):
//!     - `pub type CallInstallStageFn = for<'a> fn(&'a InstallStageCallDeps<'a>, InstallStageCallParams, InstallStagePortPayload) -> InstallStageCallFuture<'a>;`
//!     - `pub fn call_install_stage<'a>(deps: &'a InstallStageCallDeps<'a>, params: InstallStageCallParams, payload: InstallStagePortPayload) -> InstallStageCallFuture<'a>`
//!   - Internal receipt-acceptance slot projection and refusal-to-slot mapping (private helpers inside `call`, proven through `call_install_stage`):
//!     - Projects every populated field of `InstallStageInput` into canonical `InstallStageInputForms`: `PlatformContext(input.platform_context.form)`, `ArtifactBundle(ArtifactBundleFormDescriptor { operating_system, architecture, artifact_verifier })`, `StoreRootLayout(StoreRootIsolationFormDescriptor { layout, root_target_assignments, ipc_isolated_from_store_roots })`, `ConsentRecord(consent.form)`, `RedirectConfig(redirect.form)`, `CompositionPlan(plan.form)`, `OnboardingSecret(secret.form)`, `UpdateManifest(update.form)`, `RepairRequest(repair.form)`, and `UninstallRequest(UninstallRequestFormDescriptor { preservation_policy, explicit_removal_confirmed })`.
//!     - Exhaustively maps every `InstallStageCompositionRefusal` variant from [`crate::acceptance`] to its offending `InstallStageInputSlot` (`expected_slot` on `InstallStageError::receipt_form_refusal`):
//!       `InputSlotKeyMismatch { map_slot, .. }` to `map_slot`; `InputSlotNotDeclared { slot }`, `MissingRequiredInputSlot { slot, .. }`, and `UnexpectedInputSlot { slot, .. }` to `slot`;
//!       `CacheOnlyForbidsOnboardingSecret` and `OnboardingSecretRequiresConsentItem` to `OnboardingSecret`;
//!       `ArtifactPlatformMismatch` and `ArtifactVerifierMismatch` to `ArtifactBundle`;
//!       `UpdateArtifactVerifierMismatch` to `UpdateManifest`;
//!       `StoreRootAssignmentIncomplete`, `CoincidentStoreRoots`, `IpcEndpointCoincidesWithStoreRoot`, and `UnprivilegedServiceRequiresCurrentPrincipalScope` to `StoreRootLayout`;
//!       `ConsentOperatingModeMismatch` to `ConsentRecord`;
//!       `RedirectConsentConflict` and `RedirectMutationRequiresCompensableFinality` to `RedirectConfig`;
//!       `RepairControlSurfaceMismatch` to `RepairRequest`;
//!       `UninstallExplicitRemovalConfirmationRequired` and `UnexpectedExplicitRemovalConfirmationForDefaultUninstall` to `UninstallRequest`;
//!       `CollaboratorSetMismatch`, `MissingRequiredInnerFamily`, and `MissingRequiredSlotRelation` to `CompositionPlan`;
//!       and `OperationNotAdmitted`, `FinalityModeMismatch`, `DisallowedPrimaryExecutionScope`, `NonCompensableStageBeforeRefusalCapableStage`, `RefusalCapableStageAfterNonCompensableStage`, `CompensableSagaWiringMissing`, `UnexpectedSagaWiringForResumableStage`, `MissingRequiredCheckpoint`, and `OutputSlotNotDeclared` to `PlatformContext` (the sole input slot mandatory on every operation).
//! - Behind `#[cfg(any(test, feature = "test-support"))]` — reusable producer-contract and consumer-contract runners, contract outcome types, builders, and function mock (zero `port_substitute`, zero `Default` bounds on generic parameters):
//!   - Contract report and secret-free violation error:
//!     - `InstallStageContractReport` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`): `{ pub accepted_cases_verified: usize, pub refusal_cases_verified: usize }`.
//!     - `InstallStageContractViolation` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`): closed secret-free enum enumerating:
//!       - Setup and producer-conformance violations: `EmptyAcceptedCases`, `EmptyRefusalCases`, `UnregisteredMember { identifier: InstallStageIdentifier }`, `NonFreshEnvelope { case_index: usize }`, `UnadmittedProducerCase { case_index: usize, refusal: InstallStageCompositionRefusal }`, `AcceptedInvocationFailed { case_index: usize, operation: InstallOperationKind, disposition: InstallStageDisposition, refusal_detail: Option<InstallStageRefusalDetail> }`, `OutputSlotSetMismatch { case_index: usize, expected_slots: BTreeSet<InstallStageOutputSlot>, actual_slots: BTreeSet<InstallStageOutputSlot> }`, and `OutputSlotConformanceBreach { case_index: usize, slot: InstallStageOutputSlot }`.
//!       - Consumer-refusal violations: `RefusalCaseSucceeded { case_index: usize, operation: InstallOperationKind }`, `UnexpectedRefusalDisposition { case_index: usize, actual_disposition: InstallStageDisposition }`, `RefusalDetailDivergence { case_index: usize, expected_detail: Option<InstallStageRefusalDetail>, actual_detail: Option<InstallStageRefusalDetail> }`, and `UnconsumedInputsRecoveryDivergence { case_index: usize, expected_forms: BTreeMap<InstallStageInputSlot, SingleUseFormDescriptor>, actual_forms: BTreeMap<InstallStageInputSlot, SingleUseFormDescriptor> }`.
//!     - Named contract return and future aliases: `pub type InstallStageContractReturn = Result<InstallStageContractReport, InstallStageContractViolation>;` and `pub type InstallStageContractFuture<'a> = Pin<Box<dyn Future<Output = InstallStageContractReturn> + Send + 'a>>;`.
//!   - Reusable producer-contract runner (`run_install_stage_producer_contract`):
//!     - `InstallStageProducerContractParams` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`): `{ pub identifier: InstallStageIdentifier }`.
//!     - `InstallStageProducerContractCase` (`!Clone`, `!Copy`, `Send + Sync + 'static`, secret-free `Debug`): `{ pub acceptance_plan_params: InstallStageAcceptancePlanParams, pub payload: InstallStagePortPayload }`.
//!     - `InstallStageProducerContractPayload` (`!Clone`, `!Copy`, `Send + Sync + 'static`, secret-free `Debug`): `{ pub cases: Vec<InstallStageProducerContractCase> }`.
//!     - `pub type RunInstallStageProducerContractFn = for<'a> fn(&'a InstallStageCallDeps<'a>, InstallStageProducerContractParams, InstallStageProducerContractPayload) -> InstallStageContractFuture<'a>;`
//!     - `pub fn run_install_stage_producer_contract<'a>(deps: &'a InstallStageCallDeps<'a>, params: InstallStageProducerContractParams, payload: InstallStageProducerContractPayload) -> InstallStageContractFuture<'a>` proving every emitted `InstallStageOutput` conforms strictly to `InstallStageOutputForms` computed by `deps.admit_composition` and to port/declaration bounds across every accepted operation, entry surface, control surface, operating mode, platform/verifier matrix entry, redirect choice, update schema transition, and uninstall preservation policy.
//!   - Reusable consumer-contract runner (`run_install_stage_consumer_contract`):
//!     - `InstallStageConsumerContractParams` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`): `{ pub identifier: InstallStageIdentifier }`.
//!     - `InstallStageConsumerAcceptedCase` (`!Clone`, `!Copy`, `Send + Sync + 'static`, secret-free `Debug`): `{ pub acceptance_plan_params: InstallStageAcceptancePlanParams, pub payload: InstallStagePortPayload }`.
//!     - `InstallStageConsumerRefusalCase` (`!Clone`, `!Copy`, `Send + Sync + 'static`, secret-free `Debug`): `{ pub identifier: InstallStageIdentifier, pub acceptance_plan_params: InstallStageAcceptancePlanParams, pub payload: InstallStagePortPayload, pub expected_refusal_detail: Option<InstallStageRefusalDetail>, pub expected_unconsumed_inputs: UnconsumedInstallStageInputs }` (carrying its own `identifier` so refusal suites cover registered-member form/value refusals and, whenever further `InstallStageIdentifier` variants exist, unregistered-identifier refusals without altering `call`).
//!     - `InstallStageConsumerContractPayload` (`!Clone`, `!Copy`, `Send + Sync + 'static`, secret-free `Debug`): `{ pub accepted_cases: Vec<InstallStageConsumerAcceptedCase>, pub refusal_cases: Vec<InstallStageConsumerRefusalCase> }`.
//!     - `pub type RunInstallStageConsumerContractFn = for<'a> fn(&'a InstallStageCallDeps<'a>, InstallStageConsumerContractParams, InstallStageConsumerContractPayload) -> InstallStageContractFuture<'a>;`
//!     - `pub fn run_install_stage_consumer_contract<'a>(deps: &'a InstallStageCallDeps<'a>, params: InstallStageConsumerContractParams, payload: InstallStageConsumerContractPayload) -> InstallStageContractFuture<'a>` proving accepted input combinations (including at-bound values) succeed and unaccepted form descriptors, out-of-bound values, wrapper-form mismatches, and malformed runtime payloads fail with `InstallStageDisposition::ValueRefusal`, matching `InstallStageRefusalDetail` or opaque member error source, and constant-time-equal recovered `UnconsumedInstallStageInputs`.
//!   - Owned-object builders and function mock:
//!     - `build_install_stage_registered_member<'a>(declaration: &'a InstallStageMemberDeclaration, port: &'a dyn IInstallStagePort) -> InstallStageRegisteredMember<'a>` (taking both borrowed handles as handed parameters).
//!     - `InstallStageCallDepsOverrides<'a>` (manual `Default` with `None` fields) and `build_install_stage_call_deps<'a>(declaration: &'a InstallStageMemberDeclaration, port: &'a dyn IInstallStagePort, overrides: InstallStageCallDepsOverrides<'a>) -> InstallStageCallDeps<'a>` defaulting `members` to `{ Coordinator => (declaration, port) }` and `admit_composition` to `admit_install_stage_composition`.
//!     - `<Type>Overrides` (`#[derive(Default)]`) and `build_<type>` builders for `InstallStageCallParams`, `InstallStageContractReport`, `InstallStageProducerContractParams`, `InstallStageProducerContractCase`, `InstallStageProducerContractPayload` (defaulting `cases` to a canonical non-empty accepted matrix covering all seven `InstallOperationKind`s, both `OnboardingEntrySurface`s, all four `InstallControlSurface`s, and `FullNetworked` plus `CacheOnly`), `InstallStageConsumerContractParams`, `InstallStageConsumerAcceptedCase`, and `InstallStageConsumerRefusalCase`.
//!     - `InstallStageConsumerContractPayloadOverrides` (`#[derive(Default)]`) and `build_install_stage_consumer_contract_payload` defaulting `accepted_cases` to accepted at-bound forms and `refusal_cases` to unaccepted descriptors, wrapper-form mismatch, `CacheOnly` secret refusal, and out-of-bound runtime payload cases with matching expected `UnconsumedInstallStageInputs` (omitting `UnselectedIdentifier` because `Coordinator` is the sole `InstallStageIdentifier` variant and must remain registered in `deps.members` for `accepted_cases` to succeed).
//!     - Production-typed function mock `mock_call_install_stage` matching `CallInstallStageFn` and returning `Box::pin(std::future::ready(Ok(build_install_stage_output(Default::default()))))` with zero extra arguments, option bags, or call-recording state.
//!
//! Branches (canonical `Ord` across ordered call and contract structs):
//! - `BRANCH-CALL-STRUCT-ORDER`: Condition: `InstallStageCallParams` (and behind `test-support`, `InstallStageContractReport`, `InstallStageProducerContractParams`, and `InstallStageConsumerContractParams`) values are compared across single-field differences via `Ord::cmp`.
//!   Decision: derived `Ord` orders each struct deterministically by declared field order (`(identifier, acceptance_plan_params)`, `(accepted_cases_verified, refusal_cases_verified)`, and `identifier`).
//!   Dependency: `Ord::cmp`, `InstallStageIdentifier::cmp`, and `InstallStageAcceptancePlanParams::cmp`.
//!   Outcome: single-field comparisons rank strictly and deterministically in declared field order.
//!
//! Branches (secret-free `Debug` diagnostics on call dependencies and `test-support` contract payloads):
//! - `BRANCH-CALL-DEBUG-SECRET-FREE`: Condition: `InstallStageRegisteredMember`, `InstallStageCallDeps`, or any `test-support` contract case/payload struct (`InstallStageProducerContractCase`, `InstallStageProducerContractPayload`, `InstallStageConsumerAcceptedCase`, `InstallStageConsumerRefusalCase`, `InstallStageConsumerContractPayload`) is formatted via `std::fmt::Debug`.
//!   Decision: `InstallStageRegisteredMember` and `InstallStageCallDeps` render registered `InstallStageIdentifier` keys, static `InstallStageMemberDeclaration` metadata, and an opaque port placeholder without naming concrete types or reading secrets, while contract case/payload structs delegate to `InstallStagePortPayload::fmt` and `UnconsumedInstallStageInputs::fmt` rendering form descriptors alone (`SI-11`, `IC-04`).
//!   Dependency: `InstallStageMemberDeclaration::fmt`, `InstallStagePortPayload::fmt`, `UnconsumedInstallStageInputs::fmt`, and `std::fmt::Formatter::debug_struct`.
//!   Outcome: writes secret-free diagnostic output and returns `std::fmt::Result`.
//!
//! Branches (`call_install_stage`):
//! Capture verification: `#[cfg(test)]` tests prove every `call_install_stage` branch exclusively through `telemetry_capture::capture::arm` (target `"install_stage_port::call"`, bounded `max_records`), with zero local subscriber, lock, or harness.
//! Each branch records one balanced `"install_stage_call"` span with `correlation_id`, `stage_identity_digest`, and `member_id`, and exactly one in-span outcome event with `duration_micros`: `INFO` `"install_stage_call completed"` on the two success branches, and `WARN` `"install_stage_call failed"` with `disposition` and `refusal_detail` on the five error branches.
//! `BRANCH-CALL-UNSELECTED-IDENTIFIER@v2` records `value_refusal` and `unselected_identifier`; `BRANCH-CALL-ONBOARDING-SECRET-WRAPPER-FORM-MISMATCH@v2` and `BRANCH-CALL-RECEIPT-ACCEPTANCE-REFUSED@v2` record `value_refusal`, `receipt_form_refusal`, and `expected_slot`; each of the three records `unconsumed_input_forms`.
//! `BRANCH-CALL-FRESH-DISPATCH-ERROR@v2` and `BRANCH-CALL-RESUME-DISPATCH-ERROR@v2` record the propagated disposition and refusal identifiers, or `refusal_detail = "member_source"` with zero source `Display` text.
//!
//! - `BRANCH-CALL-UNSELECTED-IDENTIFIER@v2`: Condition: `deps.members.get(&params.identifier)` returns `None` on either `Fresh` or `ResumeByKey` invocation.
//!   Decision: refuses dispatch to an unregistered `InstallStageIdentifier` ahead of receipt acceptance or port invocation, recovers all caller-supplied single-use onboarding inputs intact by move via `payload.into_unconsumed_inputs()`, and emits a structured error outcome event inside the `"install_stage_call"` `tracing` span (`SI-01`, `SI-02`, `IC-01`, `IC-05`).
//!   Dependency: `BTreeMap::get`, `InstallStagePortPayload::into_unconsumed_inputs`, `InstallStageError::unselected_identifier`, and `tracing` span/event.
//!   Outcome: returns `Err(InstallStageError)` carrying `InstallStageDisposition::ValueRefusal`, `InstallStageRefusalDetail::UnselectedIdentifier { identifier: params.identifier }`, `operation: Some(params.acceptance_plan_params.stage_params.operation())`, `checkpoint: None`, and recovered `UnconsumedInstallStageInputs`.
//! - `BRANCH-CALL-ONBOARDING-SECRET-WRAPPER-FORM-MISMATCH@v2`: Condition: `params.identifier` is registered in `deps.members`, `payload.envelope` is `InstallStageInvocationEnvelope::Fresh(input)`, `input.onboarding_secret` is `Some(secret)`, and `secret.secret_form_descriptor() != secret.form.single_use_form()`.
//!   Decision: refuses a `SingleUseWrapper` whose `SingleUseFormDescriptor` disagrees with `OnboardingSecretFormDescriptor::single_use_form()` ahead of acceptance and port invocation without reading raw secret bytes, recovers the unconsumed wrapper intact by move via `payload.into_unconsumed_inputs()`, and emits a structured error outcome event inside the `"install_stage_call"` `tracing` span (`SI-11`, `IC-04`, `IC-05`).
//!   Dependency: `OnboardingSecretInput::secret_form_descriptor`, `OnboardingSecretFormDescriptor::single_use_form`, `InstallStagePortPayload::into_unconsumed_inputs`, `InstallStageError::receipt_form_refusal`, and `tracing` span/event.
//!   Outcome: returns `Err(InstallStageError)` carrying `InstallStageDisposition::ValueRefusal`, `InstallStageRefusalDetail::ReceiptFormRefusal { expected_slot: InstallStageInputSlot::OnboardingSecret }`, `operation: Some(operation)`, `checkpoint: None`, and the unconsumed `OnboardingSecret` wrapper returned intact by move.
//! - `BRANCH-CALL-RECEIPT-ACCEPTANCE-REFUSED@v2`: Condition: `params.identifier` is registered, `payload.envelope` is `Fresh(input)`, any present `OnboardingSecretInput` wrapper form matches `form.single_use_form()`, and `(deps.admit_composition)(member.declaration, params.acceptance_plan_params.clone(), projected_input_forms)` returns `Err(refusal)`.
//!   Decision: projects all populated slots of `input` into canonical `InstallStageInputForms`, maps `refusal` exhaustively across every `InstallStageCompositionRefusal` variant to its offending `expected_slot: InstallStageInputSlot` without invoking `member.port.invoke`, moves all unconsumed single-use inputs intact via `payload.into_unconsumed_inputs()`, and emits a structured error outcome event inside the `"install_stage_call"` `tracing` span (`SI-01` to `SI-20`, `IC-01` to `IC-08`).
//!   Dependency: `deps.admit_composition` (`AdmitInstallStageCompositionFn`), `InstallStagePortPayload::into_unconsumed_inputs`, `InstallStageError::receipt_form_refusal`, and `tracing` span/event.
//!   Outcome: returns `Err(InstallStageError)` carrying `InstallStageDisposition::ValueRefusal`, `InstallStageRefusalDetail::ReceiptFormRefusal { expected_slot }`, `operation: Some(operation)`, `checkpoint: None`, and recovered `UnconsumedInstallStageInputs`.
//! - `BRANCH-CALL-FRESH-DISPATCH-SUCCESS@v2`: Condition: `params.identifier` is registered, `payload.envelope` is `Fresh(input)`, wrapper-form parity and `(deps.admit_composition)` succeed, and `member.port.invoke(InstallStagePortParams { plan_params: params.acceptance_plan_params.stage_params }, payload).await` returns `Ok(output)`.
//!   Decision: dispatches the admitted `Fresh` envelope to `member.port.invoke` without holding any `tracing` span-entry guard across `.await`, emits a structured success outcome event inside the `"install_stage_call"` span carrying non-secret output slot count, active-probe readiness flag, and completed checkpoint count, and returns `Ok(output)` directly (`SI-01` to `SI-20`, `IC-01` to `IC-08`).
//!   Dependency: `deps.admit_composition`, `IInstallStagePort::invoke`, `InstallStageOutput::present_slots`, `InstallStageOutput::admits_protected_operations`, and `tracing` span/event.
//!   Outcome: returns `Ok(InstallStageOutput)` directly with zero per-function return wrapper.
//! - `BRANCH-CALL-FRESH-DISPATCH-ERROR@v2`: Condition: `params.identifier` is registered, `payload.envelope` is `Fresh(input)`, wrapper-form parity and `(deps.admit_composition)` succeed, and `member.port.invoke(port_params, payload).await` returns `Err(error)`.
//!   Decision: emits a structured error outcome event inside the `"install_stage_call"` span carrying `error.disposition().name()`, `error.safe_recovery_action().name()`, the refusal detail name or `"member_source"`, opaque-source presence flag, and form-descriptor-only `unconsumed_input_forms` metadata without reading raw secret bytes, and propagates `Err(error)` unchanged (`SI-01` to `SI-20`, `IC-01` to `IC-08`).
//!   Dependency: `deps.admit_composition`, `IInstallStagePort::invoke`, `InstallStageError::disposition`, `InstallStageError::safe_recovery_action`, `InstallStageError::refusal_detail`, `InstallStageError::member_source`, `InstallStageError::unconsumed_input_forms`, and `tracing` span/event.
//!   Outcome: returns `Err(InstallStageError)` unchanged, preserving opaque member error downcasting and by-move `UnconsumedInstallStageInputs` recovery.
//! - `BRANCH-CALL-RESUME-DISPATCH-SUCCESS@v2`: Condition: `params.identifier` is registered, `payload.envelope` is `InstallStageInvocationEnvelope::ResumeByKey`, and `member.port.invoke(InstallStagePortParams { plan_params: params.acceptance_plan_params.stage_params }, payload).await` returns `Ok(output)`.
//!   Decision: bypasses forward `Fresh` input-form projection because single-use inputs are already in durable store custody, invokes `member.port.invoke` directly without holding a `tracing` span-entry guard across `.await`, emits a structured success outcome event inside the `"install_stage_call"` span, and returns `Ok(output)` directly (`SI-08`, `SI-14`, `SI-15`, `SI-17`, `IC-07`).
//!   Dependency: `IInstallStagePort::invoke`, `InstallStageOutput::present_slots`, `InstallStageOutput::admits_protected_operations`, and `tracing` span/event.
//!   Outcome: returns `Ok(InstallStageOutput)` directly with zero per-function return wrapper.
//! - `BRANCH-CALL-RESUME-DISPATCH-ERROR@v2`: Condition: `params.identifier` is registered, `payload.envelope` is `InstallStageInvocationEnvelope::ResumeByKey`, and `member.port.invoke(port_params, payload).await` returns `Err(error)`.
//!   Decision: emits a structured error outcome event inside the `"install_stage_call"` span carrying disposition, safe recovery action, refusal detail or `"member_source"`, and zero raw secret bytes, and propagates `Err(error)` unchanged (`SI-08`, `SI-14`, `SI-15`, `SI-17`, `IC-07`).
//!   Dependency: `IInstallStagePort::invoke`, `InstallStageError::disposition`, `InstallStageError::safe_recovery_action`, `InstallStageError::refusal_detail`, `InstallStageError::member_source`, and `tracing` span/event.
//!   Outcome: returns `Err(InstallStageError)` unchanged (preserving `LiveLeaseConflict`, `ReplayedFailure`, `AlreadyClaimedSingleUseOutput`, and opaque member errors).
//!
//! Branches (`run_install_stage_producer_contract`, behind `test-support`):
//! - `BRANCH-PRODUCER-CONTRACT-EMPTY-CASES`: Condition: `payload.cases.is_empty()`.
//!   Decision: refuses vacuous producer contract runs fail-closed.
//!   Dependency: none.
//!   Outcome: returns `Err(InstallStageContractViolation::EmptyAcceptedCases)`.
//! - `BRANCH-PRODUCER-CONTRACT-UNREGISTERED-MEMBER`: Condition: `payload.cases` is non-empty and `deps.members.get(&params.identifier)` returns `None`.
//!   Decision: refuses executing the producer contract against an unregistered `InstallStageIdentifier`.
//!   Dependency: `BTreeMap::get`.
//!   Outcome: returns `Err(InstallStageContractViolation::UnregisteredMember { identifier: params.identifier })`.
//! - `BRANCH-PRODUCER-CONTRACT-NON-FRESH-ENVELOPE`: Condition: case at `case_index` carries `InstallStageInvocationEnvelope::ResumeByKey`.
//!   Decision: requires `Fresh` envelopes so expected `InstallStageOutputForms` are computed deterministically from input form descriptors via `deps.admit_composition`.
//!   Dependency: none.
//!   Outcome: returns `Err(InstallStageContractViolation::NonFreshEnvelope { case_index })`.
//! - `BRANCH-PRODUCER-CONTRACT-UNADMITTED-CASE`: Condition: case at `case_index` carries `Fresh(input)` and `(deps.admit_composition)(member.declaration, case.acceptance_plan_params.clone(), projected_input_forms)` returns `Err(refusal)`.
//!   Decision: refuses unadmitted producer fixture inputs ahead of member invocation (`IC-05`).
//!   Dependency: `deps.admit_composition`.
//!   Outcome: returns `Err(InstallStageContractViolation::UnadmittedProducerCase { case_index, refusal })`.
//! - `BRANCH-PRODUCER-CONTRACT-INVOCATION-FAILED`: Condition: case at `case_index` is admitted and `call_install_stage(deps, call_params, case.payload).await` returns `Err(error)`.
//!   Decision: fails closed reporting the member's failure on an admitted input form with secret-free disposition and refusal detail metadata.
//!   Dependency: `call_install_stage`, `InstallStageError::disposition`, and `InstallStageError::refusal_detail`.
//!   Outcome: returns `Err(InstallStageContractViolation::AcceptedInvocationFailed { case_index, operation, disposition, refusal_detail })`.
//! - `BRANCH-PRODUCER-CONTRACT-OUTPUT-SLOT-SET-MISMATCH`: Condition: `call_install_stage` returns `Ok(output)` whose `output.present_slots()` differs from the exact key set of `expected_output_forms.output_slots`.
//!   Decision: fails closed when emitted output slots diverge from the computed `InstallStageOutputForms` slot set (`IC-05`).
//!   Dependency: `call_install_stage` and `InstallStageOutput::present_slots`.
//!   Outcome: returns `Err(InstallStageContractViolation::OutputSlotSetMismatch { case_index, expected_slots, actual_slots })`.
//! - `BRANCH-PRODUCER-CONTRACT-OUTPUT-CONFORMANCE-BREACH`: Condition: `output.present_slots()` matches `expected_output_forms.output_slots`, and scanning present slots in canonical ascending `InstallStageOutputSlot` order detects a field or bound violation:
//!   `InstallReceipt` disagrees on member id, operation, entry/control surface, operating mode, platform, state-preservation flag, `config_schema_version >= MIN_CONFIG_SCHEMA_VERSION`, update transition, uninstall policy, `service_actions_applied.len() <= MAX_SERVICE_ACTIONS_PER_RUN`, or non-`None` identity/DID anchors under `CacheOnly`;
//!   `StoreMigrationReceipt` disagrees on layout, IPC isolation, or operation;
//!   `RedirectBackupReceipt` disagrees on redirect form or backup requirement;
//!   `CompositionStatementReceipt` disagrees on composition form, `swarm_provisioning`, or required endpoint coverage;
//!   `HealthReport` disagrees on form descriptor, exceeds `active_probe_timeout_millis`, or fails `output.admits_protected_operations()`;
//!   or `CheckpointLedgerReceipt` disagrees on operation, finality mode, crash repetition, outcome record version, idempotency scope, `completed_checkpoints.len() <= MAX_COMPLETED_CHECKPOINTS_PER_RUN`, duplicate/missing required checkpoints, or `settlement_outcome_envelope` record-version and fencing-token parity.
//!   Decision: fails closed naming the lowest offending `InstallStageOutputSlot` in canonical ascending order (`SI-01` to `SI-20`, `IC-01` to `IC-08`).
//!   Dependency: `InstallStageOutput::admits_protected_operations`, `SettlementOutcomeEnvelope::record_version`, and `SettlementOutcomeEnvelope::fencing_token`.
//!   Outcome: returns `Err(InstallStageContractViolation::OutputSlotConformanceBreach { case_index, slot })`.
//! - `BRANCH-PRODUCER-CONTRACT-PASSED`: Condition: every case in `payload.cases` is admitted, succeeds via `call_install_stage`, and passes all output-slot presence and conformance checks.
//!   Decision: records the total verified accepted case count and zero refusal cases.
//!   Dependency: `call_install_stage` and `deps.admit_composition`.
//!   Outcome: returns `Ok(InstallStageContractReport { accepted_cases_verified: case_count, refusal_cases_verified: 0 })`.
//!
//! Branches (`run_install_stage_consumer_contract`, behind `test-support`):
//! - `BRANCH-CONSUMER-CONTRACT-EMPTY-ACCEPTED-CASES`: Condition: `payload.accepted_cases.is_empty()`.
//!   Decision: refuses vacuous accepted-form consumer coverage fail-closed.
//!   Dependency: none.
//!   Outcome: returns `Err(InstallStageContractViolation::EmptyAcceptedCases)`.
//! - `BRANCH-CONSUMER-CONTRACT-EMPTY-REFUSAL-CASES`: Condition: `payload.accepted_cases` is non-empty and `payload.refusal_cases.is_empty()`.
//!   Decision: refuses consumer contract runs lacking unaccepted-descriptor, boundary, and malformed-value refusal coverage fail-closed.
//!   Dependency: none.
//!   Outcome: returns `Err(InstallStageContractViolation::EmptyRefusalCases)`.
//! - `BRANCH-CONSUMER-CONTRACT-ACCEPTED-FAILED`: Condition: executing an accepted case at `case_index` in `payload.accepted_cases` via `call_install_stage` returns `Err(error)`.
//!   Decision: fails closed reporting the accepted consumer form or at-bound input rejected by the member under test (`SI-01` to `SI-20`, `IC-01` to `IC-08`).
//!   Dependency: `call_install_stage`, `InstallStageError::disposition`, and `InstallStageError::refusal_detail`.
//!   Outcome: returns `Err(InstallStageContractViolation::AcceptedInvocationFailed { case_index, operation, disposition, refusal_detail })`.
//! - `BRANCH-CONSUMER-CONTRACT-REFUSAL-UNEXPECTED-SUCCESS`: Condition: executing a refusal case at `case_index` in `payload.refusal_cases` via `call_install_stage` returns `Ok(_output)`.
//!   Decision: fails closed because an unaccepted descriptor, out-of-bound value, wrapper-form mismatch, or malformed payload was accepted instead of refused (`IC-05`).
//!   Dependency: `call_install_stage`.
//!   Outcome: returns `Err(InstallStageContractViolation::RefusalCaseSucceeded { case_index, operation })`.
//! - `BRANCH-CONSUMER-CONTRACT-UNEXPECTED-DISPOSITION`: Condition: a refusal case at `case_index` returns `Err(error)` whose `error.disposition() != InstallStageDisposition::ValueRefusal`.
//!   Decision: enforces that every unaccepted descriptor, out-of-bound value, and malformed payload fails strictly with `InstallStageDisposition::ValueRefusal` performing zero irreversible effect (`SI-01` to `SI-20`, `IC-01` to `IC-08`).
//!   Dependency: `call_install_stage` and `InstallStageError::disposition`.
//!   Outcome: returns `Err(InstallStageContractViolation::UnexpectedRefusalDisposition { case_index, actual_disposition })`.
//! - `BRANCH-CONSUMER-CONTRACT-REFUSAL-DETAIL-DIVERGENCE`: Condition: a refusal case at `case_index` returns `ValueRefusal` where `error.refusal_detail().cloned() != case.expected_refusal_detail`, or where `case.expected_refusal_detail.is_none()` and `error.member_source().is_none()`.
//!   Decision: verifies exact family `InstallStageRefusalDetail` on selection and receipt refusals and verifies an opaque concrete member source is carried on runtime payload-value refusals.
//!   Dependency: `InstallStageError::refusal_detail` and `InstallStageError::member_source`.
//!   Outcome: returns `Err(InstallStageContractViolation::RefusalDetailDivergence { case_index, expected_detail, actual_detail })`.
//! - `BRANCH-CONSUMER-CONTRACT-UNCONSUMED-INPUTS-DIVERGENCE`: Condition: a refusal case at `case_index` passes disposition and refusal-detail checks, and `error.into_unconsumed_inputs() != case.expected_unconsumed_inputs` under test-configuration constant-time equality.
//!   Decision: proves every pre-effect consumer `ValueRefusal` returns all unconsumed single-use `OnboardingSecret` wrappers intact with matching slots and constant-time-equal secret bytes, reporting only form-descriptor maps on divergence (`SI-11`, `IC-04`).
//!   Dependency: `InstallStageError::into_unconsumed_inputs`, `UnconsumedInstallStageInputs::eq`, and `UnconsumedInstallStageInputs::form_descriptors`.
//!   Outcome: returns `Err(InstallStageContractViolation::UnconsumedInputsRecoveryDivergence { case_index, expected_forms, actual_forms })`.
//! - `BRANCH-CONSUMER-CONTRACT-PASSED`: Condition: every case in `payload.accepted_cases` succeeds via `call_install_stage` and every case in `payload.refusal_cases` fails with `InstallStageDisposition::ValueRefusal`, matching refusal detail or opaque member source, and constant-time-equal recovered `UnconsumedInstallStageInputs`.
//!   Decision: records verified accepted and refusal case counts.
//!   Dependency: `call_install_stage`, `InstallStageError::disposition`, `InstallStageError::refusal_detail`, `InstallStageError::member_source`, and `InstallStageError::into_unconsumed_inputs`.
//!   Outcome: returns `Ok(InstallStageContractReport { accepted_cases_verified, refusal_cases_verified })`.
//!
//! Branches (`InstallStageContractViolation::fmt` for `std::fmt::Display` and `std::error::Error::source`, behind `test-support`):
//! - `BRANCH-CONTRACT-VIOLATION-DISPLAY-AND-SOURCE`: Condition: any `InstallStageContractViolation` variant is formatted via `std::fmt::Display` or inspected via `std::error::Error::source`.
//!   Decision: exhaustive `match` writes secret-free diagnostics strictly from closed `.name()` projections, case indices, and `SingleUseFormDescriptor` summaries without reading raw secret bytes, and `Error::source` returns `Some(refusal)` on `UnadmittedProducerCase` and `None` on every other variant.
//!   Dependency: closed-set `.name()` projections, `InstallStageCompositionRefusal::fmt`, `InstallStageRefusalDetail::fmt`, `SingleUseFormDescriptor::fmt`, and `std::fmt::Formatter::write_fmt`.
//!   Outcome: writes secret-free violation diagnostics and returns `std::fmt::Result` (or `Option<&(dyn std::error::Error + 'static)>` from `source`).

#[cfg(any(test, feature = "test-support"))]
mod contract_consumer;
#[cfg(any(test, feature = "test-support"))]
mod contract_fmt;
#[cfg(any(test, feature = "test-support"))]
mod contract_producer;
mod dispatch;
mod instrumentation;
mod interface;
#[cfg(any(test, feature = "test-support"))]
mod interface_contract;
#[cfg(any(test, feature = "test-support"))]
mod mock;
#[cfg(any(test, feature = "test-support"))]
mod mock_cases;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_consumer_contract;
#[cfg(test)]
mod test_dispatch;
#[cfg(test)]
mod test_dispatch_runtime;
#[cfg(test)]
mod test_producer_contract;
#[cfg(test)]
mod test_support;

pub use dispatch::call_install_stage;
pub use interface::{
    CallInstallStageFn, InstallStageCallDeps, InstallStageCallParams, InstallStageRegisteredMember,
};

#[cfg(any(test, feature = "test-support"))]
pub use contract_consumer::run_install_stage_consumer_contract;
#[cfg(any(test, feature = "test-support"))]
pub use contract_producer::run_install_stage_producer_contract;
#[cfg(any(test, feature = "test-support"))]
pub use interface::{
    InstallStageConsumerAcceptedCase, InstallStageConsumerContractParams,
    InstallStageConsumerContractPayload, InstallStageConsumerRefusalCase,
    InstallStageContractFuture, InstallStageContractReport, InstallStageContractReturn,
    InstallStageContractViolation, InstallStageProducerContractCase,
    InstallStageProducerContractParams, InstallStageProducerContractPayload,
    RunInstallStageConsumerContractFn, RunInstallStageProducerContractFn,
};

#[cfg(any(test, feature = "test-support"))]
pub use mock::{
    InstallStageCallDepsOverrides, InstallStageCallParamsOverrides,
    InstallStageConsumerAcceptedCaseOverrides, InstallStageConsumerContractParamsOverrides,
    InstallStageConsumerContractPayloadOverrides, InstallStageConsumerRefusalCaseOverrides,
    InstallStageContractReportOverrides, InstallStageProducerContractCaseOverrides,
    InstallStageProducerContractParamsOverrides, InstallStageProducerContractPayloadOverrides,
    build_install_stage_call_deps, build_install_stage_call_params,
    build_install_stage_consumer_accepted_case, build_install_stage_consumer_contract_params,
    build_install_stage_consumer_contract_payload, build_install_stage_consumer_refusal_case,
    build_install_stage_contract_report, build_install_stage_producer_contract_case,
    build_install_stage_producer_contract_params, build_install_stage_producer_contract_payload,
    build_install_stage_registered_member, mock_call_install_stage,
    mock_run_install_stage_consumer_contract, mock_run_install_stage_producer_contract,
};
