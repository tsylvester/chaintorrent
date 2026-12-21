//! Single operating-system lifecycle family call entrypoint supporting fresh and key-resume invocation envelopes alongside `test-support` producer and consumer contract runners over [`crate::declaration`], [`crate::error`], [`crate::port`], [`crate::acceptance`], [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`boundary_wrappers::idempotency_primitives`], [`protocol_products::deployment_identity`], and [`protocol_products::merkle_commitment`].
//!
//! This family-call folder owns `call_lifecycle`, the sole runtime entry into `lifecycle-port` for single-instance lock management (`AcquireLock`, `ReleaseLock`, `InspectLock`), persistent daemon service lifecycle management (`InstallService`, `StartService`, `StopService`, `RestartService`, `EnableService`, `InspectService`, `RemoveService`), and provisional saga completion (`FinalizeService`, `CompensateService`), together with the reusable `#[cfg(any(test, feature = "test-support"))]` producer-contract and consumer-contract test runners (`run_lifecycle_producer_contract` and `run_lifecycle_consumer_contract`).
//! Callers in `install-stage-port` concretes, `plan-orchestrator`, `apps/installer`, and `apps/daemon` never receive an OS service-lifecycle adapter (`adapter-lifecycle-systemd`, `adapter-lifecycle-launchd`, `adapter-lifecycle-windows-service`, or `adapter-lifecycle-scheduled-task`); they pass `LifecycleCallDeps` (mapping `LifecycleIdentifier` keys to `LifecycleRegisteredMember` entries pairing static `LifecycleMemberDeclaration` metadata with uniquely owned `Box<dyn ILifecyclePort>` handles from [`crate::port`]), `LifecycleCallParams` (selecting `LifecycleIdentifier` and `LifecycleStagePlanParams` from [`crate::declaration`]), and move-only `LifecyclePayload` (`ExecutionStageIdempotencyKey` from [`boundary_wrappers::idempotency_primitives`] plus `LifecycleInvocationEnvelope::Fresh` or `LifecycleInvocationEnvelope::ResumeByKey`).
//! Before dispatching to `ILifecyclePort::invoke`, `call_lifecycle` verifies member registration and runs `accept_lifecycle` from [`crate::acceptance`] over closed descriptors from [`crate::declaration`], [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`protocol_products::deployment_identity`], and [`protocol_products::merkle_commitment`] without consuming move-only `SingleUseLifecycleAuthorizationProduct` inputs, returning any unconsumed single-use authorization intact inside `LifecycleError` from [`crate::error`] on pre-dispatch refusal and verifying `LifecycleOutcomeProduct` receipt conformance against the accepted stage's `computed_outcome_form` before returning `LifecycleFamilyOutput`.
//!
//! Requirements:
//! - `SI-06`
//! - `IC-03`
//!
//! Architectural surface and owned production types:
//! - Registered member entry and deterministic member-table dependency struct:
//!   - `LifecycleRegisteredMember { pub declaration: LifecycleMemberDeclaration, pub port: Box<dyn ILifecyclePort> }` (move-only `!Clone`, `!Copy`, `Send + Sync + 'static`, holding zero `Arc` or `Rc` handles):
//!     Pairs the member's static `LifecycleMemberDeclaration` from [`crate::declaration`] with its uniquely owned `Box<dyn ILifecyclePort>` handle from [`crate::port`] so `call_lifecycle` and the `test-support` contract runners run pre-decode `accept_lifecycle` checks from [`crate::acceptance`] without adding a non-cohesive declaration-accessor method to `ILifecyclePort`, and so composition roots dispose handles deterministically in reverse construction order once in-flight `LifecycleCallFuture` borrows settle.
//!     Implements `std::fmt::Debug` over `identifier` (`self.declaration.identifier()`) and `declaration` (`&self.declaration`) alone, avoiding any `Debug` supertrait requirement on `dyn ILifecyclePort` and reading zero adapter state or secret material.
//!   - `LifecycleCallDeps { pub members: BTreeMap<LifecycleIdentifier, LifecycleRegisteredMember> }` (move-only `!Clone`, `!Copy`, `Debug`, `Send + Sync + 'static`, holding zero `Arc` or `Rc` handles):
//!     Indexes constructed members in a `BTreeMap` keyed by totally ordered `LifecycleIdentifier` from [`crate::declaration`] (never `HashMap`) so registration iteration is deterministic and each holder receives only the member handles its declared scope requires.
//! - Call parameter struct, reused port payload and future types, and sole family-call signature:
//!   - `LifecycleCallParams { pub identifier: LifecycleIdentifier, pub plan_params: LifecycleStagePlanParams }` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`), pairing the selected `LifecycleIdentifier` with the fold-admitted `LifecycleStagePlanParams` from [`crate::declaration`] and projecting `LifecyclePortParams { plan_params: params.plan_params }` from [`crate::port`] once member lookup and pre-dispatch `accept_lifecycle` pass so the selected `&dyn ILifecyclePort` handle never receives a conflicting member identifier.
//!   - Reuses move-only `LifecyclePayload`, `LifecyclePortReturn` (`Result<LifecycleFamilyOutput, LifecycleError>`), and `LifecycleCallFuture<'a>` (`Pin<Box<dyn std::future::Future<Output = LifecyclePortReturn> + Send + 'a>>`) directly from [`crate::port`] with zero duplicate payload structs and zero per-function return wrapper.
//!   - `LifecycleCallFn` (`for<'a> fn(&'a LifecycleCallDeps, LifecycleCallParams, LifecyclePayload) -> LifecycleCallFuture<'a>`), implemented by `pub fn call_lifecycle<'a>(deps: &'a LifecycleCallDeps, params: LifecycleCallParams, payload: LifecyclePayload) -> LifecycleCallFuture<'a>`.
//! - Direct `tracing` instrumentation, non-blocking concurrency, and cancel safety:
//!   - Wraps every `call_lifecycle` invocation in a `tracing::info_span!("lifecycle_call", capability = LIFECYCLE_CAPABILITY_NAME, correlation_id = %encode_lowercase_hex(payload.idempotency_key.correlation_id()), stage_id = %encode_lowercase_hex(payload.idempotency_key.stage_identity_digest()), member = params.identifier.name(), operation = params.plan_params.operation().name(), execution_scope = payload.idempotency_key.execution_scope_kind().name(), issued_at_unix_millis = payload.idempotency_key.issued_at_unix_millis())` (encoding the `32`-byte run correlation key and `64`-byte stage identity digest from [`boundary_wrappers::idempotency_primitives`] as lowercase hex without `Debug` formatting) attached to the returned `LifecycleCallFuture<'a>` via `tracing::Instrument::instrument`.
//!   - Emits one structured `tracing` outcome event inside that span carrying `duration_micros` (measured monotonically via `std::time::Instant` and `u64::try_from(elapsed.as_micros()).unwrap_or(u64::MAX)` strictly for telemetry without influencing any branch, product, or error while all domain timestamps enter through caller-supplied `ExecutionStageIdempotencyKey` and boundary products) and `outcome` (`"ok"` or `"err"`).
//!     On `Err(error)`, records `disposition` (`error.disposition().name()`), `cause_kind` (`error.cause_kind().name()`), `refusal_kind` (`error.refusal_detail().map_or("none", LifecycleRefusalDetail::refusal_name)`), `refusal_detail` (formatted via `LifecycleRefusalDetail`'s canonical-identifier `Display` when `Some`, or `"none"` when `None`), `recovery_action` (`error.recovery_action().name()`), `has_unconsumed_authorization` (`error.has_unconsumed_authorization()`), and `unconsumed_authorization_form` (canonical `<authorization_kind.name()>:<privilege_scope.name()>:<lock_scope.name()>:<principal_id_form.name()>` from `error.unconsumed_authorization_form()`, or `"none"`), rendering canonical identifiers and closed form descriptors alone with zero raw secret or single-use nonce bytes (`SI-06`, `IC-03`, [`boundary_wrappers::secret_wrapper`]).
//!   - Borrows `&'a LifecycleCallDeps` immutably with zero lock guards or borrowed cells held across `.await` points, runs zero thread-blocking calls, and remains cancel-safe (performing zero OS mutation and zero single-use custody commit if dropped prior to port custody handoff, and leaving any post-custody in-flight lease to lapse without renewal to `reconcile`).
//!
//! Behind `#[cfg(any(test, feature = "test-support"))]` (owned-object builders, function mocks, and reusable producer and consumer contract runners; keeping the stateful in-memory `ILifecyclePort` substitute and port-contract runner in `port_substitute` so `call` stays acyclic above `port_substitute`):
//! - Contract sample-bound constants: `MAX_LIFECYCLE_CONTRACT_CASES_PER_FORM` (`256_u32`, bounding per-form `proptest` sample generation) and `DEFAULT_LIFECYCLE_CONTRACT_CASES_PER_FORM` (`8_u32`, bounded builder default keeping contract suites fast and deterministic).
//! - Owned-object `Overrides` (`#[derive(Default)]`), `build_*` builders, and standalone function mock for the production surface:
//!   - `LifecycleRegisteredMemberOverrides { pub declaration: Option<LifecycleMemberDeclaration> }` and `build_lifecycle_registered_member(port: Box<dyn ILifecyclePort>, overrides: LifecycleRegisteredMemberOverrides) -> LifecycleRegisteredMember` (taking handed `port: Box<dyn ILifecyclePort>` ahead of `overrides`, defaulting `declaration` via `build_lifecycle_member_declaration(Default::default())` from [`crate::declaration`]).
//!   - `LifecycleCallDepsOverrides { pub members: Option<BTreeMap<LifecycleIdentifier, LifecycleRegisteredMember>> }` and `build_lifecycle_call_deps(overrides: LifecycleCallDepsOverrides) -> LifecycleCallDeps` (defaulting `members` to `BTreeMap::new()`).
//!   - `LifecycleCallParamsOverrides { pub identifier: Option<LifecycleIdentifier>, pub plan_params: Option<LifecycleStagePlanParams> }` and `build_lifecycle_call_params(overrides: LifecycleCallParamsOverrides) -> LifecycleCallParams` (defaulting `identifier` to `LifecycleIdentifier::Systemd` and `plan_params` via `build_lifecycle_stage_plan_params(Default::default())` from [`crate::declaration`]).
//!   - `mock_call_lifecycle<'a>(_deps: &'a LifecycleCallDeps, _params: LifecycleCallParams, _payload: LifecyclePayload) -> LifecycleCallFuture<'a>` matching `LifecycleCallFn` with zero extra parameters and returning `Box::pin(std::future::ready(Ok(build_lifecycle_family_output(Default::default()))))`.
//! - Closed contract-check identifier, persisted regression fixture, and typed contract error:
//!   - `LifecycleContractCheck` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, `Display`), exposing `ALL` (`[Self; 12]`) in strictly ascending derived `Ord` order and `pub const fn name(self) -> &'static str` (`Display` writing `self.name()`), enumerating `RegisteredMemberLookup`, `CasesPerFormBounds`, `ProducerAcceptedCallSucceeds`, `ProducerOutcomeFormAndInheritance`, `ProducerSettledSlotRoundTrip`, `ConsumerAcceptedFormsAndBoundsSucceed`, `ConsumerUnacceptedDescriptorRefused`, `ConsumerOutOfBoundsPayloadRefused`, `ConsumerMalformedEncodingRefused`, `ConsumerRelationalMismatchRefused`, `ConsumerExecutionScopeOrResumeRefused`, and `ConsumerSingleUseRecoveryPreserved` (snake-case spellings).
//!   - `LifecycleContractRegressionCase { pub check: LifecycleContractCheck, pub plan_params: LifecycleStagePlanParams, pub idempotency_key: ExecutionStageIdempotencyKey, pub command_form: LifecycleCommandFormDescriptor, pub raw_command_bytes: Vec<u8>, pub authorization_slot: LifecycleAuthorizationSlotForm, pub raw_authorization_bytes: Option<Vec<u8>>, pub authorization_single_use_form: Option<SingleUseFormDescriptor>, pub resume_by_key: bool }` (`Clone`, `Debug`, `PartialEq`, `Eq`), paired with `LifecycleContractRegressionCaseOverrides` (`#[derive(Default)]`, typing `pub raw_authorization_bytes: Option<Option<Vec<u8>>>` and `pub authorization_single_use_form: Option<Option<SingleUseFormDescriptor>>`) and `build_lifecycle_contract_regression_case`:
//!     - Defaults: `check` to `LifecycleContractCheck::ProducerAcceptedCallSucceeds`; `plan_params` to `build_lifecycle_stage_plan_params(Default::default())` (`CompensableMutation` over `InstallService`, requiring `PresenceConfirmedMutation` with `MatchingPrincipalUnitAndFencingFloor`); `idempotency_key` to `build_execution_stage_idempotency_key(Default::default())` (`ExecutionIdempotencyScopeKind::StageExecution`); `command_form` to `plan_params.expected_command_form()`; `raw_command_bytes` to `build_lifecycle_command_product(Default::default()).encoded_bytes().to_vec()`; `authorization_slot` to `plan_params.authorization_slot()`; `raw_authorization_bytes` to `Some(build_single_use_lifecycle_authorization_product(Default::default()).encoded_bytes().to_vec())`; `authorization_single_use_form` to `None`; and `resume_by_key` to `false` (the default command and authorization views sharing the default principal, unit name, and fencing token so the slot relation holds).
//!     - Replay: reconstructs commands via `wrap_untrusted_lifecycle_command_bytes(case.command_form, case.raw_command_bytes.clone())`, leaves the authorization absent when `case.raw_authorization_bytes` is `None`, and otherwise, under `case.authorization_slot == LifecycleAuthorizationSlotForm::Required(form)` (the supplied authorization's form), rebuilds move-only `SingleUseLifecycleAuthorizationProduct` on every pass via `try_wrap_untrusted_single_use_lifecycle_authorization_with_single_use_form(form, single_use_form, &bytes)` when `case.authorization_single_use_form` is `Some(single_use_form)` and via `wrap_untrusted_single_use_lifecycle_authorization_bytes(form, bytes)` when `None`.
//!   - `LifecycleContractError` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`, holding zero `Arc`/`Rc` handles, zero raw secret bytes, and zero text identifier fields), enumerating:
//!     - Precondition, regression-fixture, and counter variants: `UnregisteredContractMember { identifier: LifecycleIdentifier }`, `CasesPerFormOutOfBounds { cases_per_form: u32, max_cases_per_form: u32 }`, `InvalidRegressionCase { check: LifecycleContractCheck, declaration_error: Option<LifecycleDeclarationError> }`, and `CaseCountOverflow`.
//!     - Execution-failure variants: `UnexpectedCallDisposition { member: LifecycleIdentifier, check: LifecycleContractCheck, actual_disposition: Option<LifecycleDisposition>, actual_refusal_kind: Option<LifecycleRefusalKind>, minimal_case: Option<LifecycleContractRegressionCase> }`, `OutcomeConformanceFailure { member: LifecycleIdentifier, check: LifecycleContractCheck, expected_outcome_form: LifecycleOutcomeFormDescriptor, actual_outcome_form: LifecycleOutcomeFormDescriptor, declaration_error: Option<LifecycleDeclarationError>, minimal_case: Option<LifecycleContractRegressionCase> }`, and `MissingSingleUseAuthorizationRecovery { member: LifecycleIdentifier, check: LifecycleContractCheck, disposition: LifecycleDisposition, minimal_case: Option<LifecycleContractRegressionCase> }`.
//! - Reusable asynchronous producer-contract and consumer-contract runners (returning boxed `Send` futures because `lifecycle-port` carries zero async-executor dependency, allowing `tokio`-backed OS adapter test targets to `.await` both runners natively without nested-runtime panics while in-crate unit tests poll futures deterministically via `std::task::Waker`):
//!   - Producer contract runner (`run_lifecycle_producer_contract`):
//!     - Signature types: `LifecycleProducerContractParams { pub identifier: LifecycleIdentifier, pub cases_per_form: u32 }`, `LifecycleProducerContractPayload { pub seed: [u8; 32], pub regression_cases: Vec<LifecycleContractRegressionCase> }`, `LifecycleProducerContractSuccessReturn { pub member: LifecycleIdentifier, pub cases_verified: usize }`, `LifecycleProducerContractReturn` (`Result<LifecycleProducerContractSuccessReturn, LifecycleContractError>`), `LifecycleProducerContractFuture<'a>` (`Pin<Box<dyn std::future::Future<Output = LifecycleProducerContractReturn> + Send + 'a>>`), and `LifecycleProducerContractFn` (`for<'a> fn(&'a LifecycleCallDeps, LifecycleProducerContractParams, LifecycleProducerContractPayload) -> LifecycleProducerContractFuture<'a>`).
//!     - Test-support builders and mock: `LifecycleProducerContractParamsOverrides` / `build_lifecycle_producer_contract_params`, `LifecycleProducerContractPayloadOverrides` / `build_lifecycle_producer_contract_payload`, `LifecycleProducerContractSuccessReturnOverrides` / `build_lifecycle_producer_contract_success_return`, and `mock_run_lifecycle_producer_contract`.
//!     - Execution contract: validates reconstruction of every entry in `payload.regression_cases` ahead of calling `call_lifecycle` and records each `Fresh` call's command `encoded_bytes()`, authorization `encoded_bytes()`, and `Some(authorization.single_use_form_descriptor())` before `LifecyclePayload` moves so failure fixtures replay byte-for-byte.
//!       Replays `payload.regression_cases` ahead of ChaCha-seeded `proptest` samples across every accepted `(operation, privilege_scope, lock_scope, principal_id_form, suite_id_form, binary_root_codec, authorization_slot, finality_mode)` combination of the member's `LifecycleMemberDeclaration` in lifecycle prerequisite sequence (`InspectLock` / `AcquireLock` / `ReleaseLock` and `InspectService` / `InstallService` / `FinalizeService` or `CompensateService` / `EnableService` / `StartService` / `RestartService` / `StopService` / `RemoveService`) on distinct per-cycle `LifecycleUnitName`s and unique per-call `ExecutionStageIdempotencyKey`s, proving every emitted `LifecycleOutcomeProduct` passes `decode_receipt`, `inherited_output_fields` provenance against `LifecycleInputSlot::Command`, and irreversible `SettledOutputSlot` (`OutputSlotCustodyMode::PublicMultiUse`) round-trip conformance.
//!   - Consumer contract runner (`run_lifecycle_consumer_contract`):
//!     - Signature types: `LifecycleConsumerContractParams { pub identifier: LifecycleIdentifier, pub cases_per_form: u32 }`, `LifecycleConsumerContractPayload { pub seed: [u8; 32], pub regression_cases: Vec<LifecycleContractRegressionCase> }`, `LifecycleConsumerContractSuccessReturn { pub member: LifecycleIdentifier, pub accepted_cases_verified: usize, pub refusal_cases_verified: usize }`, `LifecycleConsumerContractReturn` (`Result<LifecycleConsumerContractSuccessReturn, LifecycleContractError>`), `LifecycleConsumerContractFuture<'a>` (`Pin<Box<dyn std::future::Future<Output = LifecycleConsumerContractReturn> + Send + 'a>>`), and `LifecycleConsumerContractFn` (`for<'a> fn(&'a LifecycleCallDeps, LifecycleConsumerContractParams, LifecycleConsumerContractPayload) -> LifecycleConsumerContractFuture<'a>`).
//!     - Test-support builders and mock: `LifecycleConsumerContractParamsOverrides` / `build_lifecycle_consumer_contract_params`, `LifecycleConsumerContractPayloadOverrides` / `build_lifecycle_consumer_contract_payload`, `LifecycleConsumerContractSuccessReturnOverrides` / `build_lifecycle_consumer_contract_success_return`, and `mock_run_lifecycle_consumer_contract`.
//!     - Accepted forms and closed-descriptor refusals: validates `payload.regression_cases` reconstruction up front, snapshots command `encoded_bytes()`, authorization `encoded_bytes()`, and `Some(authorization.single_use_form_descriptor())` before `LifecyclePayload` moves (so memory-only, mismatched-wrapper, and sentinel cases replay byte-for-byte), and replays `payload.regression_cases` ahead of seeded `proptest` runs proving that accepted single-slot `(Command)` and relational `(Command, Authorization)` combinations (`LifecycleSlotRelation::MatchingPrincipalUnitAndFencingFloor`) succeed and that every unaccepted closed `LifecycleCommandFormDescriptor`, `LifecycleAuthorizationSlotForm`, host platform, privilege scope, lock scope, principal width, binary-root codec, operation, or finality mode fails with `(LifecycleDisposition::ValueRefusal, LifecycleRefusalDetail::ReceiptFormRefusal)` across both `call_lifecycle` and direct `registered.port.invoke` from [`crate::port`].
//!       Unaccepted single-use wrapper forms — the `SecretCustodyClass::MemoryOnly` product from `build_memory_only_single_use_lifecycle_authorization_product` (refused as `MemoryOnlySingleUseCustodyRefused`) and `try_wrap_untrusted_single_use_lifecycle_authorization_with_single_use_form(form, SingleUseFormDescriptor::PublicUnscoped { material_kind: PublicSingleUseMaterialKind::SignedIntent, declared_byte_length: form.encoded_byte_length() }, valid.encoded_bytes())` (refused as `SingleUseAuthorizationWrapperFormMismatch`) — each fail with `(LifecycleDisposition::ValueRefusal, LifecycleRefusalDetail::ReceiptFormRefusal { expected_slot: LifecycleReceiptSlot::Authorization })` across both `call_lifecycle` and direct `registered.port.invoke` and return the authorization unconsumed.
//!     - Boundary extremes: proves acceptance at each declared bound (`1`- and `64`-byte `LifecycleUnitName`, `1_000`/`86_400_000` ms lease TTL, `500`/`300_000` ms deadline, `INITIAL_FENCING_TOKEN_VALUE = 1`, exact fencing-floor equality, `MIN_ISSUED_AT_UNIX_MILLIS = 1`) and proves `ValueRefusal` with unconsumed authorization recovery across the exact just-outside frames emitted by `build_out_of_bounds_lifecycle_command_products` and `build_out_of_bounds_single_use_lifecycle_authorizations` over each accepted form's boundary view.
//!     - Malformed encodings, relational mismatches, and single-use recovery: proves shrinking malformed encodings (`arb_malformed_*`), mismatched relational pairs (`arb_mismatched_lifecycle_input_pair`, plus a deterministic `try_new`-valid pair whose authorization `minimum_fencing_token` is advanced past the command's fencing token under `ConsumerRelationalMismatchRefused`), out-of-scope `ExecutionIdempotencyScopeKind` keys, and `LifecycleInvocationEnvelope::ResumeByKey` on read-only `Inspection` operations fail with `ValueRefusal` while returning every supplied `SingleUseLifecycleAuthorizationProduct` unconsumed via `into_unconsumed_authorization`.
//! - No folder fuzz target: because `call` operates strictly over typed call structures and delegates all raw wire-frame parsing and receipt conformance decoding to [`crate::declaration`] (fuzzed by `fuzz/fuzz_targets/declaration.rs`), this folder declares no separate fuzz target and proves its obligations through `Covers:`-tagged `///` doctests and in-folder unit tests using test-local `ILifecyclePort` implementations covering normal, fault-injecting, and malformed-outcome responses.
//!
//! Branches (`call_lifecycle`):
//! - `BRANCH-CALL-UNSELECTED-IDENTIFIER`:
//!   Condition: `deps.members.get(&params.identifier)` returns `None`, or returns `Some(registered)` with `registered.declaration.identifier() != params.identifier`.
//!   Decision: refuses unregistered or miskeyed `LifecycleIdentifier` prior to acceptance or port dispatch, destructuring `payload.envelope` so any move-only `SingleUseLifecycleAuthorizationProduct` inside `LifecycleInvocationEnvelope::Fresh` is carried unconsumed into `LifecycleErrorSpec::PreCustodyRefusal` (`None` on `LifecycleInvocationEnvelope::ResumeByKey`).
//!   Dependency: `BTreeMap::get`, `LifecycleMemberDeclaration::identifier` from [`crate::declaration`], and `LifecycleError::new` from [`crate::error`].
//!   Outcome: emits a structured error outcome event inside the `tracing` call span and returns `LifecycleCallFuture` resolving to `Err(LifecycleError)` (`LifecycleDisposition::ValueRefusal`, `LifecycleRefusalDetail::UnselectedIdentifier { identifier: params.identifier }`, carrying any unconsumed `SingleUseLifecycleAuthorizationProduct`).
//! - `BRANCH-CALL-PRE-DISPATCH-FORM-REFUSAL`:
//!   Condition: `deps.members.get(&params.identifier)` resolves to `Some(registered)` with `registered.declaration.identifier() == params.identifier`, and `accept_lifecycle` over `(registered.declaration.clone(), params.plan_params)` and the envelope's form descriptors (`input.input_forms()` and `input.authorization.as_ref().map(SingleUseLifecycleAuthorizationProduct::single_use_form_descriptor)` on `LifecycleInvocationEnvelope::Fresh(ref input)`, or `params.plan_params.expected_input_forms()` and the planned single-use form descriptor on `LifecycleInvocationEnvelope::ResumeByKey`) returns `Err(composition_refusal)`.
//!   Decision: refuses unaccepted declaration, stage-plan, command-slot, authorization-slot, or memory-only single-use wrapper forms ahead of `ILifecyclePort::invoke` without consuming move-only `SingleUseLifecycleAuthorizationProduct`, mapping `composition_refusal.refused_input_slot()` via `LifecycleReceiptSlot::from_input_slot` (attributing `IncompatibleAuthorizationKindForOperation` and `MissingRequiredSlotRelation` to `LifecycleReceiptSlot::Authorization` and remaining declaration or stage-plan refusals to `LifecycleReceiptSlot::Command`).
//!   Dependency: `LifecycleFamilyInput::input_forms`, `SingleUseLifecycleAuthorizationProduct::single_use_form_descriptor`, `LifecycleStagePlanParams::expected_input_forms`, `LifecycleStagePlanParams::authorization_slot`, and `LifecycleAuthorizationFormDescriptor::single_use_form_descriptor` from [`crate::declaration`], `accept_lifecycle` and `LifecycleCompositionRefusal::refused_input_slot` from [`crate::acceptance`], and `LifecycleReceiptSlot::from_input_slot` and `LifecycleError::new` from [`crate::error`].
//!   Outcome: emits a structured error outcome event inside the `tracing` call span and returns `LifecycleCallFuture` resolving to `Err(LifecycleError)` (`LifecycleDisposition::ValueRefusal`, `LifecycleRefusalDetail::ReceiptFormRefusal { expected_slot }`, carrying any unconsumed `SingleUseLifecycleAuthorizationProduct`).
//! - `BRANCH-CALL-PORT-ERROR-PROPAGATED`:
//!   Condition: member lookup and `accept_lifecycle` succeed (`Ok(accepted_forms)`), and `registered.port.invoke(LifecyclePortParams { plan_params: params.plan_params }, payload).await` returns `Err(port_error)`.
//!   Decision: propagates `port_error` intact across every `LifecycleDisposition` variant, preserving opaque `MemberSource` reference downcasting, `LifecycleRefusalDetail` causes (`ReceiptFormRefusal`, `ReplayedFailure`, `LiveLeaseConflict`, `KeyPayloadMismatch`, `AlreadyClaimedSingleUseOutput`), and any moved `unconsumed_authorization`.
//!   Dependency: `accept_lifecycle` from [`crate::acceptance`], `ILifecyclePort::invoke` from [`crate::port`], and `LifecycleError` projections (`disposition`, `cause_kind`, `refusal_detail`, `recovery_action`, `has_unconsumed_authorization`, `unconsumed_authorization_form`) and `LifecycleRefusalDetail::fmt` from [`crate::error`].
//!   Outcome: emits a structured error outcome event inside the `tracing` call span and returns `Err(port_error)` unchanged.
//! - `BRANCH-CALL-OUTCOME-RECEIPT-REFUSAL-INSPECTION`:
//!   Condition: member lookup and `accept_lifecycle` succeed (`Ok(accepted_forms)`), `!params.plan_params.is_irreversible_effect()` (`InspectLock` or `InspectService`), `registered.port.invoke(LifecyclePortParams { plan_params: params.plan_params }, payload).await` returns `Ok(output)`, and `output.outcome.decode_receipt(LifecycleOutcomeProductReceiptParams { accepted_form: accepted_forms.computed_outcome_form })` returns `Err(_)`.
//!   Decision: validates the returned `LifecycleOutcomeProduct` against `accepted_forms.computed_outcome_form` prior to caller delivery, classifying non-irreversible inspection output-form or wire-frame violations as pre-custody `ValueRefusal` on `LifecycleReceiptSlot::Outcome` (`unconsumed_authorization: None`).
//!   Dependency: `accept_lifecycle` from [`crate::acceptance`], `ILifecyclePort::invoke` from [`crate::port`], `LifecycleStagePlanParams::is_irreversible_effect` and `LifecycleOutcomeProduct::decode_receipt` from [`crate::declaration`], and `LifecycleError::new` from [`crate::error`].
//!   Outcome: emits a structured error outcome event inside the `tracing` call span and returns `Err(LifecycleError)` (`LifecycleDisposition::ValueRefusal`, `LifecycleRefusalDetail::ReceiptFormRefusal { expected_slot: LifecycleReceiptSlot::Outcome }`, `unconsumed_authorization: None`).
//! - `BRANCH-CALL-OUTCOME-RECEIPT-REFUSAL-POST-EFFECT`:
//!   Condition: member lookup and `accept_lifecycle` succeed (`Ok(accepted_forms)`), `params.plan_params.is_irreversible_effect()` is `true`, `registered.port.invoke(LifecyclePortParams { plan_params: params.plan_params }, payload).await` returns `Ok(output)`, and `output.outcome.decode_receipt(LifecycleOutcomeProductReceiptParams { accepted_form: accepted_forms.computed_outcome_form })` returns `Err(_)`.
//!   Decision: validates the returned `LifecycleOutcomeProduct` against `accepted_forms.computed_outcome_form` after member settlement, classifying post-custody output-form or wire-frame violations under `LifecyclePostCustodyDisposition::SettledPostEffect` (`LifecycleDisposition::SettledPostEffectFailure`) on `LifecycleReceiptSlot::Outcome` (`unconsumed_authorization: None`).
//!   Dependency: `accept_lifecycle` from [`crate::acceptance`], `ILifecyclePort::invoke` from [`crate::port`], `LifecycleStagePlanParams::is_irreversible_effect` and `LifecycleOutcomeProduct::decode_receipt` from [`crate::declaration`], and `LifecycleError::new` from [`crate::error`].
//!   Outcome: emits a structured error outcome event inside the `tracing` call span and returns `Err(LifecycleError)` (`LifecycleDisposition::SettledPostEffectFailure`, `LifecycleRefusalDetail::ReceiptFormRefusal { expected_slot: LifecycleReceiptSlot::Outcome }`, `unconsumed_authorization: None`).
//! - `BRANCH-CALL-SUCCESS`:
//!   Condition: `deps.members.get(&params.identifier)` resolves to a matching `LifecycleRegisteredMember`, `accept_lifecycle` returns `Ok(accepted_forms)`, `registered.port.invoke(LifecyclePortParams { plan_params: params.plan_params }, payload).await` returns `Ok(output)` (across either `LifecycleInvocationEnvelope::Fresh` or `LifecycleInvocationEnvelope::ResumeByKey`), and `output.outcome.decode_receipt(LifecycleOutcomeProductReceiptParams { accepted_form: accepted_forms.computed_outcome_form })` returns `Ok(_)`.
//!   Decision: confirms the emitted `LifecycleOutcomeProduct` satisfies `accepted_forms.computed_outcome_form` (including `provisional` finality agreement and `MerkleRootForm::PlaintextPublic` `CtMerkle512Root` binary-commitment invariants on installed services) and returns `output`.
//!   Dependency: `accept_lifecycle` from [`crate::acceptance`], `ILifecyclePort::invoke` from [`crate::port`], and `LifecycleOutcomeProduct::decode_receipt` from [`crate::declaration`].
//!   Outcome: emits a structured success outcome event inside the `tracing` call span and returns `Ok(output)`.
//!
//! Branches (`LifecycleRegisteredMember::fmt` for `std::fmt::Debug`):
//! - `BRANCH-REGISTERED-MEMBER-DEBUG-METADATA-ONLY`:
//!   Condition: `LifecycleRegisteredMember` (or `LifecycleCallDeps` holding registered members) is formatted via `std::fmt::Debug`.
//!   Decision: writes `identifier` (`self.declaration.identifier()`) and `declaration` (`&self.declaration`) via `std::fmt::Formatter::debug_struct` without requiring `Debug` on `dyn ILifecyclePort` or reading adapter state or secret material.
//!   Dependency: `LifecycleMemberDeclaration::identifier` from [`crate::declaration`] and `std::fmt::Formatter::debug_struct`.
//!   Outcome: writes secret-free registration metadata and returns `std::fmt::Result`.
//!
//! Branches (`#[cfg(any(test, feature = "test-support"))]` `LifecycleContractCheck`, `LifecycleContractError`, owned-object builders, and standalone function mocks):
//! - `BRANCH-CONTRACT-CHECK-ORDER-AND-SPELLING`:
//!   Condition: `LifecycleContractCheck::ALL` is inspected across adjacent pairs or collected into `BTreeSet`, any `LifecycleContractCheck` variant is queried via `name(self)` or formatted via `std::fmt::Display`, or `LifecycleContractError` is formatted via `std::fmt::Display` or queried via `std::error::Error::source`.
//!   Decision: derived `Ord` ranks `LifecycleContractCheck::ALL` in strictly ascending declaration order; exhaustive `match` maps each of the `12` variants to its distinct canonical snake-case `&'static str` spelling (`Display` writing `self.name()`); `LifecycleContractError::fmt` formats canonical identifier `.name()` spellings, bounded counts, closed form descriptors, and, on `InvalidRegressionCase`, the check name plus any `declaration_error` with zero raw payload or secret bytes; and `LifecycleContractError::source` returns `Some(err)` when `self` is `OutcomeConformanceFailure { declaration_error: Some(err), .. }` or `InvalidRegressionCase { declaration_error: Some(err), .. }` and `None` otherwise.
//!   Dependency: `Ord::cmp`, `LifecycleContractCheck::name`, `LifecycleIdentifier::name`, `LifecycleDisposition::name`, `LifecycleRefusalKind::name`, `LifecycleDeclarationError::fmt`, and `std::fmt::Formatter::write_fmt`.
//!   Outcome: `LifecycleContractCheck::ALL` is strictly ascending under `Ord` with distinct canonical spellings, and `LifecycleContractError` emits secret-free diagnostics and accurate `Error::source` delegation.
//! - `BRANCH-TEST-SUPPORT-BUILDERS-AND-MOCKS`:
//!   Condition: test or downstream `test-support` caller invokes `build_lifecycle_registered_member`, `build_lifecycle_call_deps`, `build_lifecycle_call_params`, `mock_call_lifecycle`, `build_lifecycle_contract_regression_case`, `build_lifecycle_producer_contract_params`, `build_lifecycle_producer_contract_payload`, `build_lifecycle_producer_contract_success_return`, `mock_run_lifecycle_producer_contract`, `build_lifecycle_consumer_contract_params`, `build_lifecycle_consumer_contract_payload`, `build_lifecycle_consumer_contract_success_return`, or `mock_run_lifecycle_consumer_contract`.
//!   Decision: constructs valid owned fixtures using handed `Box<dyn ILifecyclePort>` on `build_lifecycle_registered_member` and deterministic defaults from [`crate::declaration`] and [`boundary_wrappers::idempotency_primitives`] (`DEFAULT_LIFECYCLE_CONTRACT_CASES_PER_FORM` on contract params, and `ProducerAcceptedCallSucceeds`, `expected_command_form()`, `authorization_slot()`, `encoded_bytes()` command and authorization wire frames, `authorization_single_use_form: None`, and `resume_by_key: false` on `build_lifecycle_contract_regression_case`), and returns ready `Send` futures resolving to built default success records on `mock_call_lifecycle`, `mock_run_lifecycle_producer_contract`, and `mock_run_lifecycle_consumer_contract` with zero extra parameters.
//!   Dependency: `build_lifecycle_member_declaration`, `build_lifecycle_stage_plan_params`, `build_lifecycle_family_output`, `build_lifecycle_command_product`, `build_single_use_lifecycle_authorization_product`, `LifecycleCommandProduct::encoded_bytes`, `SingleUseLifecycleAuthorizationProduct::encoded_bytes`, `LifecycleStagePlanParams::expected_command_form`, and `LifecycleStagePlanParams::authorization_slot` from [`crate::declaration`], and `build_execution_stage_idempotency_key` from [`boundary_wrappers::idempotency_primitives`].
//!   Outcome: returns valid owned fixtures and `LifecycleCallFn` / `LifecycleProducerContractFn` / `LifecycleConsumerContractFn`-compatible futures.
//!
//! Branches (`#[cfg(any(test, feature = "test-support"))]` `run_lifecycle_producer_contract`):
//! - `BRANCH-PRODUCER-CONTRACT-PRECONDITION-REFUSAL`:
//!   Condition: `params.cases_per_form == 0` or `params.cases_per_form > MAX_LIFECYCLE_CONTRACT_CASES_PER_FORM`, or `deps.members.get(&params.identifier)` returns `None` or returns `Some(registered)` with `registered.declaration.identifier() != params.identifier`.
//!   Decision: refuses out-of-range sample counts (`0` or `> MAX_LIFECYCLE_CONTRACT_CASES_PER_FORM`) ahead of sample generation and refuses unregistered or miskeyed `params.identifier` ahead of invoking `call_lifecycle`.
//!   Dependency: `BTreeMap::get` and `LifecycleMemberDeclaration::identifier` from [`crate::declaration`].
//!   Outcome: returns `Err(LifecycleContractError::CasesPerFormOutOfBounds { cases_per_form: params.cases_per_form, max_cases_per_form: MAX_LIFECYCLE_CONTRACT_CASES_PER_FORM })` or `Err(LifecycleContractError::UnregisteredContractMember { identifier: params.identifier })`.
//! - `BRANCH-PRODUCER-CONTRACT-REGRESSION-CASE-INVALID`:
//!   Condition: `params.cases_per_form` and member registration preconditions pass, and the first invalid regression case in `payload.regression_cases`, in payload order, has `raw_authorization_bytes: Some(_)` with `authorization_slot: LifecycleAuthorizationSlotForm::Absent`, `authorization_single_use_form: Some(_)` with `raw_authorization_bytes: None`, or `try_wrap_untrusted_single_use_lifecycle_authorization_with_single_use_form` returning `Err(e)`.
//!   Decision: validates reconstruction of every regression case in `payload.regression_cases` before any `call_lifecycle` invocation.
//!   Dependency: `try_wrap_untrusted_single_use_lifecycle_authorization_with_single_use_form` from [`crate::declaration`].
//!   Outcome: returns `Err(LifecycleContractError::InvalidRegressionCase { check: case.check, declaration_error })`, with `Some(e)` on constructor refusal and `None` on either field-shape conflict.
//! - `BRANCH-PRODUCER-CONTRACT-VIOLATION`:
//!   Condition: preconditions and regression-case reconstruction validate, and during `payload.regression_cases` replay or ChaCha-seeded `proptest` execution an accepted stage call returns `Err(error)`, returns an outcome failing `decode_receipt` or `inherited_output_fields` provenance against `accepted_forms.computed_outcome_form`, fails `SettledOutputSlot` round-trip conformance (`OutputSlotCustodyMode::PublicMultiUse`) on an irreversible stage, or overflows `usize::checked_add` on `cases_verified`.
//!   Decision: records command `encoded_bytes()`, authorization `encoded_bytes()`, and `Some(authorization.single_use_form_descriptor())` before `LifecyclePayload` moves, captures the minimal failing `LifecycleContractRegressionCase` (shrunk across `proptest` failures), and classifies the failure under `ProducerAcceptedCallSucceeds`, `ProducerOutcomeFormAndInheritance`, or `ProducerSettledSlotRoundTrip` (or `CaseCountOverflow`).
//!   Dependency: `call_lifecycle`, `accept_lifecycle` from [`crate::acceptance`], and `LifecycleCommandProduct::encoded_bytes`, `SingleUseLifecycleAuthorizationProduct::encoded_bytes`, `SingleUseLifecycleAuthorizationProduct::single_use_form_descriptor`, `LifecycleOutcomeProduct::decode_receipt`, `LifecycleOutcomeProduct::to_settled_output_slot`, `LifecycleOutcomeProduct::decode_from_outcome_slot`, `arb_lifecycle_command_product_for_form`, `arb_related_lifecycle_input_pair`, `wrap_untrusted_lifecycle_command_bytes`, `wrap_untrusted_single_use_lifecycle_authorization_bytes`, and `try_wrap_untrusted_single_use_lifecycle_authorization_with_single_use_form` from [`crate::declaration`].
//!   Outcome: returns `Err(LifecycleContractError)` naming the violated `LifecycleContractCheck` and carrying the reproducible `LifecycleContractRegressionCase` (or `CaseCountOverflow`).
//! - `BRANCH-PRODUCER-CONTRACT-SUCCESS`:
//!   Condition: `params.cases_per_form` lies in `1..=MAX_LIFECYCLE_CONTRACT_CASES_PER_FORM`, `params.identifier` resolves to a matching `LifecycleRegisteredMember`, every entry of `payload.regression_cases` reconstructs validly, and every replayed regression case, boundary-extreme fixture, and seeded `proptest` sample across every accepted input form and operation in lifecycle prerequisite order succeeds through `call_lifecycle` and passes `computed_outcome_form` receipt decoding, `inherited_output_fields` provenance, and irreversible `SettledOutputSlot` round-trip conformance.
//!   Decision: records command and authorization wire bytes and single-use wrapper form before moving `LifecyclePayload` and accumulates total verified producer-contract cases via `usize::checked_add`.
//!   Dependency: `call_lifecycle`, `accept_lifecycle` from [`crate::acceptance`], and `LifecycleCommandProduct::encoded_bytes`, `SingleUseLifecycleAuthorizationProduct::encoded_bytes`, `SingleUseLifecycleAuthorizationProduct::single_use_form_descriptor`, `LifecycleOutcomeProduct::decode_receipt`, `LifecycleOutcomeProduct::to_settled_output_slot`, `LifecycleOutcomeProduct::decode_from_outcome_slot`, `arb_lifecycle_command_product_for_form`, `arb_related_lifecycle_input_pair`, `wrap_untrusted_lifecycle_command_bytes`, `wrap_untrusted_single_use_lifecycle_authorization_bytes`, and `try_wrap_untrusted_single_use_lifecycle_authorization_with_single_use_form` from [`crate::declaration`].
//!   Outcome: returns `Ok(LifecycleProducerContractSuccessReturn { member: params.identifier, cases_verified })`.
//!
//! Branches (`#[cfg(any(test, feature = "test-support"))]` `run_lifecycle_consumer_contract`):
//! - `BRANCH-CONSUMER-CONTRACT-PRECONDITION-REFUSAL`:
//!   Condition: `params.cases_per_form == 0` or `params.cases_per_form > MAX_LIFECYCLE_CONTRACT_CASES_PER_FORM`, or `deps.members.get(&params.identifier)` returns `None` or returns `Some(registered)` with `registered.declaration.identifier() != params.identifier`.
//!   Decision: refuses out-of-range sample counts (`0` or `> MAX_LIFECYCLE_CONTRACT_CASES_PER_FORM`) ahead of sample generation and refuses unregistered or miskeyed `params.identifier` ahead of invoking `call_lifecycle`.
//!   Dependency: `BTreeMap::get` and `LifecycleMemberDeclaration::identifier` from [`crate::declaration`].
//!   Outcome: returns `Err(LifecycleContractError::CasesPerFormOutOfBounds { cases_per_form: params.cases_per_form, max_cases_per_form: MAX_LIFECYCLE_CONTRACT_CASES_PER_FORM })` or `Err(LifecycleContractError::UnregisteredContractMember { identifier: params.identifier })`.
//! - `BRANCH-CONSUMER-CONTRACT-REGRESSION-CASE-INVALID`:
//!   Condition: `params.cases_per_form` and member registration preconditions pass, and the first invalid regression case in `payload.regression_cases`, in payload order, has `raw_authorization_bytes: Some(_)` with `authorization_slot: LifecycleAuthorizationSlotForm::Absent`, `authorization_single_use_form: Some(_)` with `raw_authorization_bytes: None`, or `try_wrap_untrusted_single_use_lifecycle_authorization_with_single_use_form` returning `Err(e)`.
//!   Decision: validates reconstruction of every regression case in `payload.regression_cases` before any `call_lifecycle` or `registered.port.invoke` call.
//!   Dependency: `try_wrap_untrusted_single_use_lifecycle_authorization_with_single_use_form` from [`crate::declaration`].
//!   Outcome: returns `Err(LifecycleContractError::InvalidRegressionCase { check: case.check, declaration_error })`, with `Some(e)` on constructor refusal and `None` on either field-shape conflict.
//! - `BRANCH-CONSUMER-CONTRACT-VIOLATION`:
//!   Condition: preconditions and regression-case reconstruction validate, and during `payload.regression_cases` replay or seeded `proptest` execution an accepted form or declared-bound sample fails, an unaccepted closed descriptor variant fails outside `(ValueRefusal, ReceiptFormRefusal)` across either `call_lifecycle` or direct `registered.port.invoke`, or an unaccepted single-use wrapper form (`build_memory_only_single_use_lifecycle_authorization_product` or `PublicUnscoped { material_kind: SignedIntent, declared_byte_length }`) fails outside `(ValueRefusal, ReceiptFormRefusal { expected_slot: Authorization })` across either `call_lifecycle` or direct `registered.port.invoke`.
//!   Also selected when a just-outside frame from `build_out_of_bounds_*`, malformed wire encoding, cross-slot relational mismatch (`arb_mismatched_lifecycle_input_pair` or a `try_new`-valid superseded `minimum_fencing_token` pair), out-of-scope `ExecutionIdempotencyScopeKind` key, or `ResumeByKey` on `Inspection` fails outside `ValueRefusal`, any `Fresh` refusal carrying an authorization returns `None` from `into_unconsumed_authorization`, or case counting overflows `usize::checked_add`.
//!   Decision: records command `encoded_bytes()`, authorization `encoded_bytes()`, and `Some(authorization.single_use_form_descriptor())` before `LifecyclePayload` moves, captures the minimal failing `LifecycleContractRegressionCase` (shrunk across `proptest` failures), and classifies the violated `LifecycleContractCheck` variant (`ConsumerAcceptedFormsAndBoundsSucceed`, `ConsumerUnacceptedDescriptorRefused`, `ConsumerOutOfBoundsPayloadRefused`, `ConsumerMalformedEncodingRefused`, `ConsumerRelationalMismatchRefused`, `ConsumerExecutionScopeOrResumeRefused`, or `ConsumerSingleUseRecoveryPreserved`).
//!   Dependency: `call_lifecycle`, `ILifecyclePort::invoke` from [`crate::port`], `LifecycleError::disposition`, `LifecycleError::refusal_detail`, and `LifecycleError::into_unconsumed_authorization` from [`crate::error`], and `LifecycleCommandProduct::encoded_bytes`, `SingleUseLifecycleAuthorizationProduct::encoded_bytes`, `SingleUseLifecycleAuthorizationProduct::single_use_form_descriptor`, `arb_lifecycle_command_product_for_form`, `arb_related_lifecycle_input_pair`, `arb_malformed_lifecycle_command_product`, `arb_malformed_single_use_lifecycle_authorization`, `arb_mismatched_lifecycle_input_pair`, `wrap_untrusted_lifecycle_command_bytes`, `wrap_untrusted_single_use_lifecycle_authorization_bytes`, `try_wrap_untrusted_single_use_lifecycle_authorization_with_single_use_form`, `build_memory_only_single_use_lifecycle_authorization_product`, `build_out_of_bounds_lifecycle_command_products`, and `build_out_of_bounds_single_use_lifecycle_authorizations` from [`crate::declaration`].
//!   Outcome: returns `Err(LifecycleContractError)` naming the violated `LifecycleContractCheck` and carrying the reproducible `LifecycleContractRegressionCase` (or `CaseCountOverflow`).
//! - `BRANCH-CONSUMER-CONTRACT-SUCCESS`:
//!   Condition: `params.cases_per_form` lies in `1..=MAX_LIFECYCLE_CONTRACT_CASES_PER_FORM`, `params.identifier` resolves to a matching `LifecycleRegisteredMember`, every entry of `payload.regression_cases` reconstructs validly, every replayed regression case, accepted form combination, and exact declared-bound fixture succeeds, every unaccepted closed descriptor variant fails with `(ValueRefusal, ReceiptFormRefusal)`, and every unaccepted single-use wrapper form (`build_memory_only_single_use_lifecycle_authorization_product` and `PublicUnscoped { material_kind: SignedIntent, declared_byte_length }`) fails with `(ValueRefusal, ReceiptFormRefusal { expected_slot: Authorization })` across both `call_lifecycle` and direct `registered.port.invoke`.
//!   Also requires that every just-outside frame from `build_out_of_bounds_*`, malformed wire encoding, relational mismatch (including superseded `minimum_fencing_token`), out-of-scope `ExecutionIdempotencyScopeKind` key, and `ResumeByKey` inspection call fails with `ValueRefusal` while returning any supplied `SingleUseLifecycleAuthorizationProduct` unconsumed.
//!   Decision: records command and authorization wire bytes and single-use wrapper form before moving `LifecyclePayload` and accumulates `accepted_cases_verified` and `refusal_cases_verified` via `usize::checked_add`.
//!   Dependency: `call_lifecycle`, `ILifecyclePort::invoke` from [`crate::port`], `LifecycleError::disposition`, `LifecycleError::refusal_detail`, and `LifecycleError::into_unconsumed_authorization` from [`crate::error`], and `LifecycleCommandProduct::encoded_bytes`, `SingleUseLifecycleAuthorizationProduct::encoded_bytes`, `SingleUseLifecycleAuthorizationProduct::single_use_form_descriptor`, `arb_lifecycle_command_product_for_form`, `arb_related_lifecycle_input_pair`, `arb_malformed_lifecycle_command_product`, `arb_malformed_single_use_lifecycle_authorization`, `arb_mismatched_lifecycle_input_pair`, `wrap_untrusted_lifecycle_command_bytes`, `wrap_untrusted_single_use_lifecycle_authorization_bytes`, `try_wrap_untrusted_single_use_lifecycle_authorization_with_single_use_form`, `build_memory_only_single_use_lifecycle_authorization_product`, `build_out_of_bounds_lifecycle_command_products`, and `build_out_of_bounds_single_use_lifecycle_authorizations` from [`crate::declaration`].
//!   Outcome: returns `Ok(LifecycleConsumerContractSuccessReturn { member: params.identifier, accepted_cases_verified, refusal_cases_verified })`.

mod interface;
#[cfg(any(test, feature = "test-support"))]
mod interface_contract;
#[cfg(any(test, feature = "test-support"))]
mod mock;
#[cfg(any(test, feature = "test-support"))]
mod mock_consumer_contract;
#[cfg(any(test, feature = "test-support"))]
mod mock_consumer_descriptors;
#[cfg(any(test, feature = "test-support"))]
mod mock_consumer_refusals;
#[cfg(any(test, feature = "test-support"))]
mod mock_consumer_relations;
#[cfg(any(test, feature = "test-support"))]
mod mock_contract_core;
#[cfg(any(test, feature = "test-support"))]
mod mock_contract_fmt;
#[cfg(any(test, feature = "test-support"))]
mod mock_contract_verify;
#[cfg(any(test, feature = "test-support"))]
mod mock_producer_contract;
#[cfg(any(test, feature = "test-support"))]
mod mock_producer_plans;
mod telemetry;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_call;
#[cfg(test)]
mod test_call_outcomes;
#[cfg(test)]
mod test_consumer_contract;
#[cfg(test)]
mod test_harness;
#[cfg(test)]
mod test_producer_contract;

pub use self::interface::{
    LifecycleCallDeps, LifecycleCallFn, LifecycleCallParams, LifecycleRegisteredMember,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::interface_contract::{
    DEFAULT_LIFECYCLE_CONTRACT_CASES_PER_FORM, LifecycleConsumerContractFn,
    LifecycleConsumerContractFuture, LifecycleConsumerContractParams,
    LifecycleConsumerContractPayload, LifecycleConsumerContractReturn,
    LifecycleConsumerContractSuccessReturn, LifecycleContractCheck, LifecycleContractError,
    LifecycleContractRegressionCase, LifecycleProducerContractFn, LifecycleProducerContractFuture,
    LifecycleProducerContractParams, LifecycleProducerContractPayload,
    LifecycleProducerContractReturn, LifecycleProducerContractSuccessReturn,
    MAX_LIFECYCLE_CONTRACT_CASES_PER_FORM,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock::{
    LifecycleCallDepsOverrides, LifecycleCallParamsOverrides,
    LifecycleConsumerContractParamsOverrides, LifecycleConsumerContractPayloadOverrides,
    LifecycleConsumerContractSuccessReturnOverrides, LifecycleContractRegressionCaseOverrides,
    LifecycleProducerContractParamsOverrides, LifecycleProducerContractPayloadOverrides,
    LifecycleProducerContractSuccessReturnOverrides, LifecycleRegisteredMemberOverrides,
    build_lifecycle_call_deps, build_lifecycle_call_params,
    build_lifecycle_consumer_contract_params, build_lifecycle_consumer_contract_payload,
    build_lifecycle_consumer_contract_success_return, build_lifecycle_contract_regression_case,
    build_lifecycle_producer_contract_params, build_lifecycle_producer_contract_payload,
    build_lifecycle_producer_contract_success_return, build_lifecycle_registered_member,
    mock_call_lifecycle, mock_run_lifecycle_consumer_contract,
    mock_run_lifecycle_producer_contract,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock_consumer_contract::run_lifecycle_consumer_contract;
#[cfg(any(test, feature = "test-support"))]
pub use self::mock_producer_contract::run_lifecycle_producer_contract;

use std::fmt::{Debug, Formatter};
use std::time::Instant;

use tracing::Instrument;

use crate::acceptance::{
    LifecycleAcceptanceDeps, LifecycleAcceptanceParams, LifecycleAcceptancePayload,
    accept_lifecycle,
};
use crate::declaration::{
    LifecycleAuthorizationSlotForm, LifecycleInvocationEnvelope,
    LifecycleOutcomeProductReceiptParams, SingleUseLifecycleAuthorizationProduct,
};
use crate::error::{
    LIFECYCLE_CAPABILITY_NAME, LifecycleError, LifecycleErrorSpec, LifecycleErrorVerifiedParams,
    LifecyclePostCustodyDisposition, LifecyclePreCustodyDisposition, LifecycleReceiptSlot,
    LifecycleVerifiedPreCustodyRefusalDetail,
};
use crate::port::{LifecycleCallFuture, LifecyclePayload, LifecyclePortParams};

use self::telemetry::{
    emit_call_error_event, emit_call_success_event, encode_lowercase_hex,
    map_composition_refusal_slot,
};

impl Debug for LifecycleRegisteredMember {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LifecycleRegisteredMember")
            .field("identifier", &self.declaration.identifier())
            .field("declaration", &self.declaration)
            .finish()
    }
}

fn extract_unconsumed_authorization(
    envelope: LifecycleInvocationEnvelope,
) -> Option<SingleUseLifecycleAuthorizationProduct> {
    match envelope {
        LifecycleInvocationEnvelope::Fresh(input) => input.authorization,
        LifecycleInvocationEnvelope::ResumeByKey => None,
    }
}

/// Dispatches an operating-system lifecycle call by [`crate::declaration::LifecycleIdentifier`] across `Fresh` and `ResumeByKey` envelopes inside a secret-free workspace `tracing` span (`SI-06`, `IC-03`).
///
/// # Examples
///
/// ```
/// // Covers: SI-06, IC-03, BRANCH-CALL-UNSELECTED-IDENTIFIER, BRANCH-REGISTERED-MEMBER-DEBUG-METADATA-ONLY
/// // Contract: call_lifecycle refuses unregistered identifiers with ValueRefusal UnselectedIdentifier while LifecycleRegisteredMember Debug formats metadata only.
/// // Arrange: an empty LifecycleCallDeps, a registered Systemd LifecycleRegisteredMember over a minimal ILifecyclePort, an InspectLock stage plan, and a Fresh payload.
/// // Act: inspect LifecycleRegisteredMember Debug formatting and poll call_lifecycle against empty deps.
/// // Assert: Debug exposes Systemd metadata only and empty-deps call returns Err equal to the whole UnselectedIdentifier ValueRefusal LifecycleError.
/// use std::collections::{BTreeMap, BTreeSet};
/// use std::task::{Context, Poll, Waker};
///
/// use boundary_wrappers::idempotency_primitives::{
///     CORRELATION_ID_BYTE_LENGTH, ExecutionIdempotencyScopeKind, ExecutionStageIdempotencyKey,
///     ExecutionStageIdempotencyKeyConstructorParams, FencingToken, MIN_ISSUED_AT_UNIX_MILLIS,
///     STAGE_IDENTITY_DIGEST_BYTE_LENGTH,
/// };
/// use lifecycle_port::call::{
///     LifecycleCallDeps, LifecycleCallParams, LifecycleRegisteredMember, call_lifecycle,
/// };
/// use lifecycle_port::declaration::{
///     LifecycleCommandProduct, LifecycleCommandProductConstructorParams, LifecycleCommandView,
///     LifecycleCompensableRefusalSpec, LifecycleCrashRepetitionBehavior, LifecycleFamilyInput,
///     LifecycleFinalitySpec, LifecycleHostPlatform, LifecycleIdentifier,
///     LifecycleInspectionOperation, LifecycleInvocationEnvelope, LifecycleLockCommandView,
///     LifecycleLockScope, LifecycleLockScopeAdmission, LifecycleMemberDeclaration,
///     LifecycleMemberDeclarationParams, LifecycleMemberFinalityProfile, LifecycleOperationKind,
///     LifecyclePrincipalWidthAdmission, LifecyclePrivilegeScope, LifecyclePrivilegeScopeAdmission,
///     LifecycleStageEffectSpec, LifecycleStagePlanParams, LifecycleStagePlanVerifiedParams,
///     LifecycleUnitName, LifecycleUnitNameConstructorParams, MIN_LIFECYCLE_LEASE_TTL_MILLIS,
/// };
/// use lifecycle_port::error::{
///     LifecycleError, LifecycleErrorSpec, LifecycleErrorVerifiedParams,
///     LifecyclePreCustodyDisposition, LifecycleReceiptSlot,
///     LifecycleVerifiedPreCustodyRefusalDetail,
/// };
/// use lifecycle_port::port::{
///     ILifecyclePort, LifecycleCallFuture, LifecyclePayload, LifecyclePortParams,
/// };
/// use protocol_products::deployment_identity::{
///     CompatibilitySuiteIdFormDescriptor, EVM_PRINCIPAL_ID_BYTES, EvmBytes20PrincipalView,
///     PrincipalId, PrincipalIdConstructorParams, PrincipalIdFormDescriptor, PrincipalIdView,
/// };
/// use protocol_products::merkle_commitment::MerkleCodecKind;
///
/// struct DocStubPort;
/// impl ILifecyclePort for DocStubPort {
///     fn invoke<'a>(
///         &'a self,
///         _params: LifecyclePortParams,
///         _payload: LifecyclePayload,
///     ) -> LifecycleCallFuture<'a> {
///         Box::pin(std::future::ready(Err(LifecycleError::new(
///             LifecycleErrorVerifiedParams {
///                 spec: LifecycleErrorSpec::PreCustodyRefusal {
///                     disposition: LifecyclePreCustodyDisposition::ValueRefusal,
///                     detail: LifecycleVerifiedPreCustodyRefusalDetail::ReceiptFormRefusal {
///                         expected_slot: LifecycleReceiptSlot::Command,
///                     },
///                     unconsumed_authorization: None,
///                 },
///             },
///         ))))
///     }
/// }
///
/// // Arrange
/// let declaration = LifecycleMemberDeclaration::new(LifecycleMemberDeclarationParams {
///     identifier: LifecycleIdentifier::Systemd,
///     host_platform: LifecycleHostPlatform::Linux,
///     privilege_admission: LifecyclePrivilegeScopeAdmission::SystemElevatedAndUserPersistent,
///     lock_admission: LifecycleLockScopeAdmission::MachineAndUserPrincipalSingleInstance,
///     principal_admission: LifecyclePrincipalWidthAdmission::EvmBytes20AndProtocolBytes64,
///     finality_profile: LifecycleMemberFinalityProfile::CompensableAndResumable {
///         primary_finality: LifecycleFinalitySpec::Compensable {
///             refusal_spec: LifecycleCompensableRefusalSpec::MayFollowOwnEffectAfterAdmission,
///             default_crash_repetition:
///                 LifecycleCrashRepetitionBehavior::DeduplicatedByServiceState,
///         },
///     },
///     crash_repeating_primary_mutations: BTreeSet::new(),
/// });
/// let registered = LifecycleRegisteredMember {
///     declaration,
///     port: Box::new(DocStubPort),
/// };
/// let member_debug = format!("{registered:?}");
/// let empty_deps = LifecycleCallDeps {
///     members: BTreeMap::new(),
/// };
/// let plan_params = LifecycleStagePlanParams::new(LifecycleStagePlanVerifiedParams {
///     effect_spec: LifecycleStageEffectSpec::Inspection {
///         operation: LifecycleInspectionOperation::InspectLock,
///     },
///     host_platform: LifecycleHostPlatform::Linux,
///     privilege_scope: LifecyclePrivilegeScope::UserPersistent,
///     lock_scope: LifecycleLockScope::UserPrincipalSingleInstance,
///     principal_id_form: PrincipalIdFormDescriptor::EvmBytes20,
///     suite_id_form: CompatibilitySuiteIdFormDescriptor::CanonicalBytes64,
///     binary_root_codec: MerkleCodecKind::FieldFrame,
/// });
/// let principal = PrincipalId::try_new(PrincipalIdConstructorParams {
///     form_descriptor: PrincipalIdFormDescriptor::EvmBytes20,
///     view: PrincipalIdView::EvmBytes20(EvmBytes20PrincipalView {
///         bytes: [0x11_u8; EVM_PRINCIPAL_ID_BYTES],
///     }),
/// })?;
/// let unit = LifecycleUnitName::try_new(LifecycleUnitNameConstructorParams {
///     name: "chaintorrent.lock".to_owned(),
/// })?;
/// let cmd_view = LifecycleCommandView::SingleInstanceLock(LifecycleLockCommandView {
///     operation: LifecycleOperationKind::InspectLock,
///     host_platform: LifecycleHostPlatform::Linux,
///     privilege_scope: LifecyclePrivilegeScope::UserPersistent,
///     lock_scope: LifecycleLockScope::UserPrincipalSingleInstance,
///     owner_principal: principal,
///     service_unit_id: unit,
///     fencing_token: FencingToken::initial(),
///     lease_ttl_millis: MIN_LIFECYCLE_LEASE_TTL_MILLIS,
/// });
/// let cmd = LifecycleCommandProduct::try_new(LifecycleCommandProductConstructorParams {
///     form_descriptor: cmd_view.form_descriptor(),
///     view: cmd_view,
/// })?;
/// let key = ExecutionStageIdempotencyKey::try_new(
///     ExecutionStageIdempotencyKeyConstructorParams {
///         scope_kind: ExecutionIdempotencyScopeKind::StageExecution,
///         correlation_id: [0x11_u8; CORRELATION_ID_BYTE_LENGTH],
///         stage_identity_digest: [0x22_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH],
///         issued_at_unix_millis: MIN_ISSUED_AT_UNIX_MILLIS,
///     },
/// )?;
///
/// // Act
/// let mut cx = Context::from_waker(Waker::noop());
/// let mut err_fut = call_lifecycle(
///     &empty_deps,
///     LifecycleCallParams {
///         identifier: LifecycleIdentifier::Systemd,
///         plan_params,
///     },
///     LifecyclePayload {
///         idempotency_key: key,
///         envelope: LifecycleInvocationEnvelope::Fresh(LifecycleFamilyInput {
///             command: cmd,
///             authorization: None,
///         }),
///     },
/// );
/// let err_out = match err_fut.as_mut().poll(&mut cx) {
///     Poll::Ready(res) => res,
///     Poll::Pending => panic!("unselected identifier resolves immediately"),
/// };
///
/// // Assert
/// assert!(member_debug.contains("LifecycleRegisteredMember") && member_debug.contains("Systemd"));
/// assert_eq!(
///     err_out,
///     Err(LifecycleError::new(LifecycleErrorVerifiedParams {
///         spec: LifecycleErrorSpec::PreCustodyRefusal {
///             disposition: LifecyclePreCustodyDisposition::ValueRefusal,
///             detail: LifecycleVerifiedPreCustodyRefusalDetail::UnselectedIdentifier {
///                 identifier: LifecycleIdentifier::Systemd,
///             },
///             unconsumed_authorization: None,
///         },
///     }))
/// );
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[must_use]
pub fn call_lifecycle<'a>(
    deps: &'a LifecycleCallDeps,
    params: LifecycleCallParams,
    payload: LifecyclePayload,
) -> LifecycleCallFuture<'a> {
    let correlation_id_hex = encode_lowercase_hex(payload.idempotency_key.correlation_id());
    let stage_id_hex = encode_lowercase_hex(payload.idempotency_key.stage_identity_digest());
    let span = tracing::info_span!(
        "lifecycle_call",
        capability = LIFECYCLE_CAPABILITY_NAME,
        correlation_id = %correlation_id_hex,
        stage_id = %stage_id_hex,
        member = params.identifier.name(),
        operation = params.plan_params.operation().name(),
        execution_scope = payload.idempotency_key.execution_scope_kind().name(),
        issued_at_unix_millis = payload.idempotency_key.issued_at_unix_millis(),
    );

    Box::pin(
        async move {
            let started_at = Instant::now();
            let registered = match deps.members.get(&params.identifier) {
                Some(entry) if entry.declaration.identifier() == params.identifier => entry,
                Some(_) | None => {
                    let error = LifecycleError::new(LifecycleErrorVerifiedParams {
                        spec: LifecycleErrorSpec::PreCustodyRefusal {
                            disposition: LifecyclePreCustodyDisposition::ValueRefusal,
                            detail:
                                LifecycleVerifiedPreCustodyRefusalDetail::UnselectedIdentifier {
                                    identifier: params.identifier,
                                },
                            unconsumed_authorization: extract_unconsumed_authorization(
                                payload.envelope,
                            ),
                        },
                    });
                    emit_call_error_event(&error, started_at);
                    return Err(error);
                }
            };

            let (input_forms, received_single_use_form) = match &payload.envelope {
                LifecycleInvocationEnvelope::Fresh(input) => (
                    input.input_forms(),
                    input
                        .authorization
                        .as_ref()
                        .map(SingleUseLifecycleAuthorizationProduct::single_use_form_descriptor),
                ),
                LifecycleInvocationEnvelope::ResumeByKey => (
                    params.plan_params.expected_input_forms(),
                    match params.plan_params.authorization_slot() {
                        LifecycleAuthorizationSlotForm::Absent => None,
                        LifecycleAuthorizationSlotForm::Required(auth_form) => {
                            Some(auth_form.single_use_form_descriptor())
                        }
                    },
                ),
            };

            let accepted_forms = match accept_lifecycle(
                &LifecycleAcceptanceDeps,
                LifecycleAcceptanceParams {
                    declaration: registered.declaration.clone(),
                    plan_params: params.plan_params,
                },
                LifecycleAcceptancePayload {
                    input_forms,
                    received_single_use_form,
                },
            ) {
                Ok(accepted) => accepted,
                Err(composition_refusal) => {
                    let expected_slot = map_composition_refusal_slot(composition_refusal);
                    let error = LifecycleError::new(LifecycleErrorVerifiedParams {
                        spec: LifecycleErrorSpec::PreCustodyRefusal {
                            disposition: LifecyclePreCustodyDisposition::ValueRefusal,
                            detail: LifecycleVerifiedPreCustodyRefusalDetail::ReceiptFormRefusal {
                                expected_slot,
                            },
                            unconsumed_authorization: extract_unconsumed_authorization(
                                payload.envelope,
                            ),
                        },
                    });
                    emit_call_error_event(&error, started_at);
                    return Err(error);
                }
            };

            let output = match registered
                .port
                .invoke(
                    LifecyclePortParams {
                        plan_params: params.plan_params,
                    },
                    payload,
                )
                .await
            {
                Ok(out) => out,
                Err(port_error) => {
                    emit_call_error_event(&port_error, started_at);
                    return Err(port_error);
                }
            };

            if output
                .outcome
                .decode_receipt(LifecycleOutcomeProductReceiptParams {
                    accepted_form: accepted_forms.computed_outcome_form,
                })
                .is_err()
            {
                let spec = if params.plan_params.is_irreversible_effect() {
                    LifecycleErrorSpec::PostCustodyRefusal {
                        disposition: LifecyclePostCustodyDisposition::SettledPostEffect,
                        detail: LifecycleVerifiedPreCustodyRefusalDetail::ReceiptFormRefusal {
                            expected_slot: LifecycleReceiptSlot::Outcome,
                        },
                    }
                } else {
                    LifecycleErrorSpec::PreCustodyRefusal {
                        disposition: LifecyclePreCustodyDisposition::ValueRefusal,
                        detail: LifecycleVerifiedPreCustodyRefusalDetail::ReceiptFormRefusal {
                            expected_slot: LifecycleReceiptSlot::Outcome,
                        },
                        unconsumed_authorization: None,
                    }
                };
                let error = LifecycleError::new(LifecycleErrorVerifiedParams { spec });
                emit_call_error_event(&error, started_at);
                return Err(error);
            }

            emit_call_success_event(started_at);
            Ok(output)
        }
        .instrument(span),
    )
}
