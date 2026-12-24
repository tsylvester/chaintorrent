//! Single `envelope-port` family call entrypoint and `test-support` reusable producer and consumer contract test runners over [`crate::declaration`], [`crate::error`], [`crate::port`], [`crate::acceptance`], [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`boundary_wrappers::idempotency_primitives`], [`protocol_products::deployment_identity`], [`protocol_products::key_commitment`], [`protocol_products::credential_forms`], [`protocol_products::envelope_and_pop_forms`], and [`protocol_products::compatibility_suite`].
#![cfg_attr(
    test,
    doc = "",
    doc = " Also cross-references [`telemetry_capture::capture`] for `#[cfg(test)]` telemetry assertions via `telemetry-capture` (`[dev-dependencies]`, `features = [\"test-support\"]`)."
)]
//!
//! Owns the sole `envelope-port` family call entrypoint (`call_envelope`) dispatching constructed `IEnvelopePort` members keyed in an ordered `BTreeMap` by `EnvelopeIdentifier` across recipient bearer-delivery (`Module-LWE` Category 5 and Category 3, `Alternative D` `DualModuleLweBls12_381`, and curve-instantiated `ElGamal`) and `Q17g` pairwise device-pairing (`ML-KEM-1024` `0x0042` and `MLKEM1024-P384` `0x0051`) envelope operations without exposing concretes, callbacks, vendor types, or algebraic-capability types to callers.
//! Pre-dispatch family refusals (`UnselectedIdentifier` and `OperationMismatch`) build `EnvelopeError` exclusively through its infallible constructor `EnvelopeError::new` over `EnvelopeInfallibleErrorParams` (never `EnvelopeError::try_new`), preserving unconsumed move-only `WrapCoinsProduct` inputs (`CR-04` recipient wrap randomness and `IW-05` `Q17g` hedged coin `m`) by move and surfacing member outcomes from [`crate::port`] intact.
//! Behind `#[cfg(any(test, feature = "test-support"))]`, this folder also owns `EnvelopeCall*` builders, `mock_call_envelope`, multi-sample seeded `proptest` form, bound, unaccepted-descriptor, and malformed-encoding generators, and reusable four-slot producer and consumer contract test runners (`run_envelope_producer_contract` and `run_envelope_consumer_contract`) proving receipt-decoder conformance against computed `EnvelopeOutputForms` from [`crate::acceptance`], bounded descriptor refusals at and just outside every declared bound, malformed-encoding `ValueRefusal` handling, and unconsumed single-use `WrapCoinsProduct` move recovery with persisted regression replay.
//!
//! Requirements:
//! - `CR-04@v2`
//! - `IW-05@v2`
//!
//! Architectural surface and owned types (with zero shared prefix or suffix across every closed enum's variants and zero private-field classes hosted beside standalone functions):
//! - Four-slot family call signature, ordered member map, and boundary union types (`interface.rs` and `mod.rs`):
//!   - Named collaborator, map, direct two-arm return, `Send` future, and function-pointer aliases (`interface.rs`, naming every composed generic so no signature carries an inline `Result`, `Pin<Box<...>>`, or `BTreeMap<...>`):
//!     - `EnvelopePortHandle` (`std::sync::Arc<dyn IEnvelopePort>` over `IEnvelopePort` from [`crate::port`]);
//!     - `EnvelopeMemberMap` (`std::collections::BTreeMap<EnvelopeIdentifier, EnvelopePortHandle>` over `EnvelopeIdentifier` from [`crate::declaration`], forbidding `HashMap` and `HashSet`);
//!     - `EnvelopeCallReturn` (`Result<EnvelopeCallOutput, EnvelopeError>` over `EnvelopeError` from [`crate::error`], returning `EnvelopeCallOutput` or `EnvelopeError` directly with zero per-function `<Fn>SuccessReturn` or `<Fn>ErrorReturn` wrapper);
//!     - `EnvelopeCallFuture<'a>` (`std::pin::Pin<Box<dyn std::future::Future<Output = EnvelopeCallReturn> + Send + 'a>>`);
//!     - `CallEnvelopeFn` (`for<'a> fn(&'a EnvelopeCallDeps, EnvelopeCallParams, EnvelopeCallPayload) -> EnvelopeCallFuture<'a>`).
//!   - `EnvelopeCallDeps` (`{ pub members: EnvelopeMemberMap }`, `Clone`, `Send + Sync + 'static`): holds only the constructed `IEnvelopePort` handles keyed by `EnvelopeIdentifier` and implements secret-free `std::fmt::Debug` rendering registered `EnvelopeIdentifier::name()` spellings in deterministic ascending `BTreeMap` key order without requiring `IEnvelopePort: Debug` or leaking concrete types.
//!   - `EnvelopeCallParams` (`{ pub identifier: EnvelopeIdentifier, pub plan_params: EnvelopeStagePlanParams }`, `Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash` over [`crate::declaration`]): pairs the selected `EnvelopeIdentifier` with the stage's pre-run `EnvelopeStagePlanParams` from the admitted plan.
//!   - `EnvelopeCallInput` (move-only `!Clone`, `!Copy`, `Debug`, `#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]`, `Send + Sync + 'static`):
//!     - Arms: `GenerateKeys(EnvelopeGenerateKeysInput)`, `VerifyPop(EnvelopeVerifyPopInput)`, `Wrap(Box<EnvelopeWrapInput>)`, and `Unwrap(EnvelopeUnwrapInput)` over operation input sums from [`crate::port`].
//!     - Projections and single-use recovery: `const fn operation(&self) -> EnvelopeOperation` and `const fn channel_role(&self) -> EnvelopeChannelRole` over [`crate::declaration`]; borrow-only `input_forms(&self) -> EnvelopeInputForms` reading `.form_descriptor()` across [`boundary_wrappers::secret_wrapper`], [`protocol_products::deployment_identity`], [`protocol_products::key_commitment`], [`protocol_products::credential_forms`], and [`protocol_products::envelope_and_pop_forms`] without decoding payload bytes or consuming single-use `WrapCoinsProduct`; and consuming `into_unconsumed_single_use_inputs(self) -> EnvelopeUnconsumedSingleUseInputs` over [`crate::error`] moving `WrapCoinsProduct` out of `Wrap` (`RecipientDelivery` and `PairwiseDevicePairing`) and returning `EnvelopeUnconsumedSingleUseInputs::empty()` on `GenerateKeys`, `VerifyPop`, and `Unwrap`.
//!   - `EnvelopeCallInvocation` (`Fresh(Box<EnvelopeCallInput>)` and `ResumeByKey`, move-only `!Clone`, `!Copy`, `Debug`, `#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]`, `Send + Sync + 'static`, exposing consuming `into_unconsumed_single_use_inputs(self) -> EnvelopeUnconsumedSingleUseInputs`) and `EnvelopeCallPayload` (`{ pub idempotency_key: StageIdempotencyKey, pub invocation: EnvelopeCallInvocation }`, move-only `!Clone`, `!Copy`, `Debug`, `#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]`, `Send + Sync + 'static`, over `StageIdempotencyKey` from [`boundary_wrappers::idempotency_primitives`]).
//!   - `EnvelopeCallOutput` (`Clone`, `Debug`, `#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]`, `Send + Sync + 'static`): `GenerateKeys(EnvelopeGenerateKeysOutput)`, `VerifyPop(EnvelopeVerifyPopOutput)`, `Wrap(EnvelopeWrapOutput)`, and `Unwrap(EnvelopeUnwrapOutput)` over operation output sums from [`crate::port`], exposing `const fn operation(&self) -> EnvelopeOperation` and `const fn channel_role(&self) -> EnvelopeChannelRole`.
//!   - Primary family call entrypoint: `call_envelope<'a>(deps: &'a EnvelopeCallDeps, params: EnvelopeCallParams, payload: EnvelopeCallPayload) -> EnvelopeCallFuture<'a>`.
//!     - Direct workspace `tracing` instrumentation: executes every `call_envelope` invocation and its returned `EnvelopeCallFuture` inside a `"envelope_port.call"` `tracing::info_span!` carrying canonical lowercase-hex `run_key` (`StageIdempotencyKey::correlation_id` from [`boundary_wrappers::idempotency_primitives`]), `<scope_kind>:<lowercase_hex_stage_identity_digest>` `stage_id` (`IdempotencyScopeKind::name` and canonical lowercase-hex `StageIdempotencyKey::stage_identity_digest`), and canonical `.name()` `member_id` (`EnvelopeIdentifier::name` from [`crate::declaration`]).
//!     - Structured secret-free outcome event: emits a structured secret-free `tracing` outcome event inside `"envelope_port.call"` on every `Ok` and `Err` exit path carrying monotonic write-only `duration_micros` (`#[cfg(not(target_arch = "wasm32"))]` `std::time::Instant` elapsed microseconds with `#[cfg(target_arch = "wasm32")]` `0_u64` fallback) and, on `Err(EnvelopeError)`, canonical `.name()` `disposition` (`EnvelopeDisposition::name`), canonical `.name()` `cause_kind` (`EnvelopeCauseKind::name`), optional `refusal_detail` (over [`crate::error`]), and `unconsumed_single_use_count`, with zero `Debug`-formatted identifiers or raw secrets.
//!     - Test-only telemetry capture contract: `#[cfg(test)]` instrumentation assertions capture and verify all `"envelope_port.call"` spans, enter/exit counts across `.await` suspension, parent links, and secret-free outcome events exclusively through `telemetry_capture::capture::arm` (`telemetry-capture` in `[dev-dependencies]` with `features = ["test-support"]`, scoped to target `"envelope_port::call"` with a bounded `max_records` limit), with zero local `tracing::Subscriber`, zero `set_global_default`/`set_default`/`with_default`/`rebuild_interest_cache` calls in tests, zero local capture harness wrapper, and zero retries, warm-up loops, yields, sleeps, or locks (`CR-04@v2`, `IW-05@v2`).
//!   - Rationale: `call_envelope` emits spans and outcome events directly through the workspace `tracing` facade and measures monotonic write-only `duration_micros` via `#[cfg(not(target_arch = "wasm32"))]` `std::time::Instant` with a `#[cfg(target_arch = "wasm32")]` `0_u64` fallback rather than injecting a logger adapter or `clock-port` handle into `EnvelopeCallDeps`, because `EnvelopeCallDeps` holds only the constructed `IEnvelopePort` member handles `call_envelope` dispatches, `duration_micros` is write-only operational telemetry that never influences domain decisions, return values, or error states, and the `0_u64` `wasm32` fallback preserves portable compilation on targets where `std::time::Instant` lacks a host timer.
//!   - Rationale: typing `EnvelopeMemberMap` as `BTreeMap<EnvelopeIdentifier, Arc<dyn IEnvelopePort>>` lets composition roots construct each selected concrete once post-fold and supply narrowed deterministic member maps to inner-calling stages and chain adapters (`concrete-q17g-pairing-stage`, `concrete-consumption-stage`, `concrete-delivery-stage`, `concrete-identity-stage`, `concrete-first-finder-stage`, `concrete-install-stage`, `concrete-publish-stage`, `concrete-claim-stage`, `adapter-chain-base`, and `adapter-chain-pq`) without exposing concrete packages (`CR-04`, `IW-05`).
//!   - Rationale: `call_envelope` refuses only `UnselectedIdentifier` (when `params.identifier` is absent from `deps.members`) and `OperationMismatch` (when `params.plan_params.operation()` disagrees with a `Fresh` `EnvelopeCallInput::operation()`, which cannot cross into a single `IEnvelopePort` method signature) via `EnvelopeError::new(EnvelopeInfallibleErrorParams::ValueRefusal { ... })`, forwarding `ResumeByKey` and same-operation `Fresh` invocations directly to the selected `IEnvelopePort` member so every member's on-receipt `accept_envelope` check, `UnsupportedKeyOnlyResume` refusal, `decode_receipt` validation, and single-use `WrapCoinsProduct` move recovery execute identically through `call_envelope` (`CR-04`, `IW-05`).
//! - Behind `#[cfg(any(test, feature = "test-support"))]`:
//!   - Owned-object builders and standalone function mock (`mock.rs`, providing `<StructName>Overrides` with `Default` and `build_<struct_name>` for every owned struct, zero builders on closed sum enums `EnvelopeCallInput`, `EnvelopeCallInvocation`, `EnvelopeCallOutput`, `EnvelopeConsumerRegressionSample`, and `EnvelopeOutputConformanceFailure`, zero stateless port stub, and zero mock variant on `EnvelopeIdentifier`):
//!     - Family-call builders and mock: `EnvelopeCallDepsOverrides` (`{ pub members: Option<EnvelopeMemberMap> }`, `Clone`, `Default`, custom secret-free `Debug`) and `build_envelope_call_deps` (defaulting `members` to an empty `EnvelopeMemberMap`), `EnvelopeCallParamsOverrides` / `build_envelope_call_params` (defaulting `EnvelopeIdentifier::MlweCat5` and `EnvelopeStagePlanParams::RecipientGenerateKeys` from [`crate::declaration`]), `EnvelopeCallPayloadOverrides` / `build_envelope_call_payload` (composing `build_stage_idempotency_key` from [`boundary_wrappers::idempotency_primitives`] and `build_recipient_generate_keys_input` from [`crate::port`]), and `mock_call_envelope` implementing `CallEnvelopeFn` with zero extra parameters.
//!   - Bounded runner constants, named `proptest::strategy::BoxedStrategy` aliases (`SecretWrapperStrategy`, `EnvelopeStagePlanParamsStrategy`, `EnvelopeCallInputStrategy`, `EnvelopeAcceptedGenerateKeysFixtureStrategy`, `EnvelopeUnacceptedCallCaseStrategy`, and `EnvelopeMalformedCallCaseStrategy`), and multi-sample seeded `proptest` form, boundary, unaccepted-descriptor, and malformed-encoding generators:
//!     - Bounded limits: `DEFAULT_GENERATED_CONTRACT_CASES_PER_CHECK: u32` (`8`), `MAX_GENERATED_CONTRACT_CASES_PER_CHECK: u32` (`256`), and `MAX_CONTRACT_FUTURE_POLLS: u32` (`4_096`, bounding pure-`std` `std::task::Wake` poll iterations with checked `u32::checked_add` so an unready `EnvelopeCallFuture` fails closed without hanging or requiring `tokio`).
//!     - Seed and pairwise-secret boundary strategies over [`boundary_wrappers::secret_wrapper`] and [`crate::declaration`]: `arb_key_generation_seed_secret_for_material` and `arb_key_generation_seed_secret` (`DerivedKeyMaterial` and `EntropyDraw` covering exact `32`-byte `MIN_KEY_GENERATION_SEED_BYTES`, exact `64`-byte `MAX_KEY_GENERATION_SEED_BYTES`, and seeded interior `33..=63` widths), `arb_out_of_bounds_key_generation_seed_secret` (just-outside-bound `31`-byte, `1..31`-byte, `65`-byte, and oversized widths), `arb_pairwise_secrets_payload_secret` (`RecipientEnvelopeSecret` covering exact `16`-byte `MIN_PAIRWISE_PLAINTEXT_SECRETS_BYTES`, exact `262_128`-byte `MAX_PAIRWISE_PLAINTEXT_SECRETS_BYTES`, and seeded interior widths), and `arb_out_of_bounds_pairwise_secrets_payload_secret` (just-outside-bound `15`-byte / `1..=15`-byte and `262_129`-byte / `262_129..=262_272`-byte widths).
//!     - Accepted stage-plan and input strategies over [`crate::declaration`], [`crate::acceptance`], [`boundary_wrappers::single_use_wrapper`], [`protocol_products::deployment_identity`], [`protocol_products::key_commitment`], [`protocol_products::credential_forms`], [`protocol_products::envelope_and_pop_forms`], and [`protocol_products::compatibility_suite`]: `arb_accepted_envelope_stage_plan_params`, `arb_accepted_generate_keys_stage_fixture`, and `arb_accepted_envelope_call_input_for_plan`.
//!     - Unaccepted-descriptor and shrinking malformed-encoding strategies over the same upstream form descriptors and `arb_malformed_*` generators: `arb_unaccepted_envelope_call_case` (covering unaccepted descriptor variants, disallowed `SuiteChainFormsIdentifier` / `HandshakeKeyCommitmentFormDescriptor` / `PairwiseHpkeKemId` / `CredentialForm` / `SingleUseCommitMode` values, `HolderSeed` material refusals, cross-role stage bundles, and just-outside-bound `31`/`65`-byte seed and `15`/`262_129`-byte pairwise-secret widths) and `arb_malformed_envelope_call_case` (substituting upstream `arb_malformed_*` corrupt encodings into one `EnvelopeInputSlot` at a time under accepted outer form descriptors).
//!   - Closed contract-check identifiers (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, exposing `ALL` in strictly ascending `Ord` order and total `const fn name(self) -> &'static str`):
//!     - `EnvelopeProducerContractCheck`: `PersistedRegressionReplay` (`"persisted_regression_replay"`), `AcceptedFixtureCoverage` (`"accepted_fixture_coverage"`), `GenerateKeysReceiptDecode` (`"generate_keys_receipt_decode"`), `VerifyPopWitnessBinding` (`"verify_pop_witness_binding"`), `WrapEnvelopeAndCommitReceipt` (`"wrap_envelope_and_commit_receipt"`), and `UnwrapMaterialCustody` (`"unwrap_material_custody"`).
//!     - `EnvelopeConsumerContractCheck`: `PersistedRegressionReplay` (`"persisted_regression_replay"`), `AcceptedFormsAndBoundsSucceed` (`"accepted_forms_and_bounds_succeed"`), `UnselectedIdentifierRefused` (`"unselected_identifier_refused"`), `OperationMismatchRefused` (`"operation_mismatch_refused"`), `KeyOnlyResumeRefused` (`"key_only_resume_refused"`), `UnacceptedDescriptorVariantsRefused` (`"unaccepted_descriptor_variants_refused"`), `OutsideDeclaredBoundsRefused` (`"outside_declared_bounds_refused"`), and `MalformedEncodingValueRefusal` (`"malformed_encoding_value_refusal"`).
//!   - Fixture and persisted-regression data records (`Debug`, `PartialEq`, `Eq`, move-only `!Clone`, `!Copy` so `WrapCoinsProduct` moves intact without cloning, each struct paired with `<StructName>Overrides` and `build_<struct_name>`):
//!     - `EnvelopeAcceptedStageFixture { pub plan_params: EnvelopeStagePlanParams, pub idempotency_key: StageIdempotencyKey, pub input: EnvelopeCallInput }`, `EnvelopeUnacceptedCallCase { pub plan_params: EnvelopeStagePlanParams, pub idempotency_key: StageIdempotencyKey, pub input: EnvelopeCallInput, pub expected_composition_refusal: EnvelopeCompositionRefusal }`, and `EnvelopeMalformedCallCase { pub plan_params: EnvelopeStagePlanParams, pub target_slot: EnvelopeInputSlot, pub idempotency_key: StageIdempotencyKey, pub input: EnvelopeCallInput }`.
//!     - `EnvelopeProducerRegressionCase { pub check: EnvelopeProducerContractCheck, pub fixture: EnvelopeAcceptedStageFixture }`, closed `EnvelopeConsumerRegressionSample` (`AcceptedStage(EnvelopeAcceptedStageFixture)`, `UnselectedMember { unselected_identifier: EnvelopeIdentifier, plan_params: EnvelopeStagePlanParams, idempotency_key: StageIdempotencyKey, invocation: EnvelopeCallInvocation }`, `MismatchedOperation { plan_params: EnvelopeStagePlanParams, idempotency_key: StageIdempotencyKey, input: EnvelopeCallInput }`, `ResumeAttempt { plan_params: EnvelopeStagePlanParams, idempotency_key: StageIdempotencyKey }`, `UnacceptedDescriptor(EnvelopeUnacceptedCallCase)`, and `MalformedInput(EnvelopeMalformedCallCase)`), and `EnvelopeConsumerRegressionCase { pub check: EnvelopeConsumerContractCheck, pub sample: EnvelopeConsumerRegressionSample }`.
//!   - Reusable four-slot producer contract test runner (`run_envelope_producer_contract`, `EnvelopeProducerContractFn`, `mock_run_envelope_producer_contract`, naming zero producer-consumer stage pairs and proving every emitted output solely against `accept_envelope` and the owning product package's `decode_receipt` and custody checks):
//!     - Four-slot types (`Overrides` and `build_*` builders on every struct): `EnvelopeProducerContractDeps { pub call_deps: EnvelopeCallDeps, pub acceptance_deps: EnvelopeAcceptanceDeps }`, `EnvelopeProducerContractParams { pub declaration: EnvelopeMemberDeclaration, pub generated_cases_per_plan: u32 }`, `EnvelopeProducerContractPayload { pub persisted_regressions: Vec<EnvelopeProducerRegressionCase>, pub accepted_stage_fixtures: Vec<EnvelopeAcceptedStageFixture> }`, `EnvelopeProducerContractSuccessReturn { pub member: EnvelopeIdentifier, pub verified_checks_count: usize, pub verified_cases_count: usize }`, and `EnvelopeProducerContractReturn` (`Result<EnvelopeProducerContractSuccessReturn, EnvelopeProducerContractError>`).
//!     - Uniquely owned thread-safe output conformance failure detail `EnvelopeOutputConformanceFailure` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`, zero `Arc`/`Rc`, zero raw secret bytes), carrying `SecretWrapperError`, `DeploymentIdentityError`, `KeyCommitmentError`, `CredentialFormsError`, and `EnvelopeFormsError` unchanged alongside direct witness-binding, custody-class, pairwise-bound, and commit-receipt mismatch variants.
//!     - Uniquely owned thread-safe `EnvelopeProducerContractError` (`Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`, zero `Arc`/`Rc`, zero raw secret bytes): precondition, acceptance, polling, and call-failure variants `UnregisteredDeclarationMember { member }`, `GeneratedCasesCountOutOfBounds { requested_cases, max_cases }`, `MissingRequiredAcceptedPlan { member, missing_plan_params }`, `MissingDeclaredBoundFixture { member, slot, expected_byte_length, material_kind }`, `FixtureRejectedByAcceptance { check, refusal }`, `CallFutureDidNotResolve { check, operation, poll_limit }`, and `AcceptedCallFailed { check, error }`;
//!     - Output-conformance and counter-overflow `EnvelopeProducerContractError` variants: `OutputOperationOrRoleMismatch { check, expected_operation, actual_operation, expected_role, actual_role }`, `EmittedOutputFailedReceiptDecode { check, minimized_regression: Option<Box<EnvelopeProducerRegressionCase>>, detail }` (`Some` when `proptest` shrinks a generated failing sample, `None` when a caller-supplied move-only fixture or regression was consumed by `call_envelope`), and `CounterOverflow { check }`.
//!   - Reusable four-slot consumer contract test runner (`run_envelope_consumer_contract`, `EnvelopeConsumerContractFn`, `mock_run_envelope_consumer_contract`, naming zero producer-consumer stage pairs, replaying `persisted_regressions` before seeded `proptest` runs with `FileFailurePersistence::SourceParallel("proptest-regressions")`, and proving accepted forms at exact declared bounds, refusals on every unaccepted descriptor variant and just-outside-bound width, malformed-encoding `ValueRefusal` handling, and unconsumed `WrapCoinsProduct` move recovery):
//!     - Four-slot types (`Overrides` and `build_*` builders on every struct): `EnvelopeConsumerContractDeps { pub call_deps: EnvelopeCallDeps, pub acceptance_deps: EnvelopeAcceptanceDeps }`, `EnvelopeConsumerContractParams { pub declaration: EnvelopeMemberDeclaration, pub generated_cases_per_slot: u32 }`, `EnvelopeConsumerContractPayload { pub persisted_regressions: Vec<EnvelopeConsumerRegressionCase>, pub accepted_stage_fixtures: Vec<EnvelopeAcceptedStageFixture> }`, `EnvelopeConsumerContractSuccessReturn { pub member: EnvelopeIdentifier, pub verified_checks_count: usize, pub verified_cases_count: usize }`, and `EnvelopeConsumerContractReturn` (`Result<EnvelopeConsumerContractSuccessReturn, EnvelopeConsumerContractError>`).
//!     - Uniquely owned thread-safe `EnvelopeConsumerContractError` (`Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`, zero `Arc`/`Rc`, zero raw secret bytes): precondition, acceptance, polling, and positive-case variants `UnregisteredDeclarationMember { member }`, `GeneratedCasesCountOutOfBounds { requested_cases, max_cases }`, `MissingRequiredAcceptedPlan { member, missing_plan_params }`, `MissingDeclaredBoundFixture { member, slot, expected_byte_length, material_kind }`, `FixtureRejectedByAcceptance { check, refusal }`, `CallFutureDidNotResolve { check, operation, poll_limit }`, `AcceptedInputRefused { check, error }`, and `CounterOverflow { check }`;
//!     - Negative-case `EnvelopeConsumerContractError` variants (`minimized_regression: Option<Box<EnvelopeConsumerRegressionCase>>` carrying `Some` on shrunk `proptest` failures and `None` when a caller-supplied move-only regression or deterministic check consumed its input): `NegativeCaseUnexpectedlySucceeded { check, minimized_regression }` and `UnexpectedFailureDispositionOrCause { check, expected_disposition: EnvelopeDisposition, actual_disposition: EnvelopeDisposition, expected_refusal_kind: Option<EnvelopeRefusalKind>, actual_refusal_kind: Option<EnvelopeRefusalKind>, minimized_regression }` (`Some(UnselectedIdentifier)` on `UnselectedIdentifierRefused`, `Some(ReceiptFormRefusal)` on pre-decode receipt/operation/resume checks, and `None` via `EnvelopeCauseKind::MemberSource` on `MalformedEncodingValueRefusal`);
//!     - Single-use recovery `EnvelopeConsumerContractError` variant: `MissingOrCorruptedRecoveredWrapCoins { check, expected_form: WrapCoinsFormDescriptor, actual_form: Option<WrapCoinsFormDescriptor>, minimized_regression: Option<Box<EnvelopeConsumerRegressionCase>> }`.
//!
//! Branches (`call_envelope`):
//! - `BRANCH-CALL-REFUSE-UNSELECTED-IDENTIFIER@v2`:
//!   Condition: `deps.members.get(&params.identifier)` returns `None`.
//!   Decision: refuses invocation of an unselected or unconstructed `EnvelopeIdentifier` ahead of port dispatch, moving any unconsumed `WrapCoinsProduct` (`CR-04@v2` recipient wrap coins or `IW-05@v2` `Q17g` hedged coin `m`) out of `payload.invocation` via `into_unconsumed_single_use_inputs` and building `EnvelopeError` infallibly via `EnvelopeError::new(EnvelopeInfallibleErrorParams::ValueRefusal { cause: EnvelopeInfallibleErrorCause::UnselectedIdentifier { identifier: params.identifier }, unconsumed_single_use_inputs })` (never `EnvelopeError::try_new`).
//!   Dependency: `BTreeMap::get`, `EnvelopeCallInvocation::into_unconsumed_single_use_inputs`, and `EnvelopeError::new` from [`crate::error`].
//!   Outcome: emits the secret-free failure event inside `"envelope_port.call"` (verified in `#[cfg(test)]` exclusively via `telemetry_capture::capture::arm` with zero local `tracing::Subscriber` or capture harness) and returns `EnvelopeCallFuture` resolving immediately to `Err(EnvelopeError)` (`EnvelopeDisposition::ValueRefusal`, `EnvelopeRefusalDetail::UnselectedIdentifier { identifier: params.identifier }`, preserving any unconsumed `WrapCoinsProduct` by move).
//! - `BRANCH-CALL-REFUSE-OPERATION-MISMATCH@v2`:
//!   Condition: `deps.members.get(&params.identifier)` returns `Some(_member)`, `payload.invocation` is `EnvelopeCallInvocation::Fresh(input)`, and `input.operation() != params.plan_params.operation()`.
//!   Decision: rejects mismatched `(params.plan_params.operation(), input.operation())` stage bundles ahead of port dispatch, extracting any unconsumed `WrapCoinsProduct` from `input` by move and building `EnvelopeError` infallibly via `EnvelopeError::new(EnvelopeInfallibleErrorParams::ValueRefusal { cause: EnvelopeInfallibleErrorCause::ReceiptFormRefusal { reason: EnvelopeReceiptRefusalReason::OperationMismatch { expected_operation: params.plan_params.operation(), received_operation: input.operation() } }, unconsumed_single_use_inputs })` (`CR-04@v2`, `IW-05@v2`).
//!   Dependency: `BTreeMap::get`, `EnvelopeStagePlanParams::operation` from [`crate::declaration`], `EnvelopeCallInput::operation`, `EnvelopeCallInput::into_unconsumed_single_use_inputs`, and `EnvelopeError::new` from [`crate::error`].
//!   Outcome: emits the secret-free failure event inside `"envelope_port.call"` (verified in `#[cfg(test)]` exclusively via `telemetry_capture::capture::arm` with zero local `tracing::Subscriber` or capture harness) and returns `EnvelopeCallFuture` resolving immediately to `Err(EnvelopeError)` (`EnvelopeDisposition::ValueRefusal`, `EnvelopeRefusalDetail::ReceiptFormRefusal { reason: EnvelopeReceiptRefusalReason::OperationMismatch { expected_operation, received_operation } }`, preserving any unconsumed `WrapCoinsProduct` by move).
//! - `BRANCH-CALL-DISPATCH-GENERATE-KEYS@v2`:
//!   Condition: `deps.members.get(&params.identifier)` returns `Some(member)`, `params.plan_params` is `EnvelopeStagePlanParams::RecipientGenerateKeys(plan)` or `EnvelopeStagePlanParams::PairwiseGenerateKeys(plan)`, and `payload.invocation` is `EnvelopeCallInvocation::Fresh(input)` holding `EnvelopeCallInput::GenerateKeys(gen_input)` or `EnvelopeCallInvocation::ResumeByKey`.
//!   Decision: maps `params.plan_params` to `EnvelopeGenerateKeysParams` (`RecipientDelivery(plan)` or `PairwiseDevicePairing(plan)`) and `payload` to `EnvelopeGenerateKeysPayload` (`Fresh(gen_input)` or `ResumeByKey`), polls `IEnvelopePort::generate_keys` on `member`, wraps `Ok(output)` in `EnvelopeCallOutput::GenerateKeys(output)`, and surfaces `Err(error)` unchanged (`CR-04@v2`, `IW-05@v2`).
//!   Dependency: `BTreeMap::get` and `IEnvelopePort::generate_keys` from [`crate::port`].
//!   Outcome: emits the secret-free outcome event inside `"envelope_port.call"` (verified in `#[cfg(test)]` exclusively via `telemetry_capture::capture::arm` with zero local `tracing::Subscriber` or capture harness) and returns `EnvelopeCallFuture` resolving to `Ok(EnvelopeCallOutput::GenerateKeys(output))` or propagating `Err(EnvelopeError)` intact.
//! - `BRANCH-CALL-DISPATCH-VERIFY-POP@v2`:
//!   Condition: `deps.members.get(&params.identifier)` returns `Some(member)`, `params.plan_params` is `EnvelopeStagePlanParams::RecipientVerifyPop(plan)` or `EnvelopeStagePlanParams::PairwiseVerifyPop(plan)`, and `payload.invocation` is `EnvelopeCallInvocation::Fresh(input)` holding `EnvelopeCallInput::VerifyPop(pop_input)` or `EnvelopeCallInvocation::ResumeByKey`.
//!   Decision: maps `params.plan_params` to `EnvelopeVerifyPopParams` (`RecipientDelivery(plan)` or `PairwiseDevicePairing(plan)`) and `payload` to `EnvelopeVerifyPopPayload` (`Fresh(pop_input)` or `ResumeByKey`), polls `IEnvelopePort::verify_pop` on `member`, wraps `Ok(output)` in `EnvelopeCallOutput::VerifyPop(output)`, and surfaces `Err(error)` unchanged (`CR-04@v2`, `IW-05@v2`).
//!   Dependency: `BTreeMap::get` and `IEnvelopePort::verify_pop` from [`crate::port`].
//!   Outcome: emits the secret-free outcome event inside `"envelope_port.call"` (verified in `#[cfg(test)]` exclusively via `telemetry_capture::capture::arm` with zero local `tracing::Subscriber` or capture harness) and returns `EnvelopeCallFuture` resolving to `Ok(EnvelopeCallOutput::VerifyPop(output))` or propagating `Err(EnvelopeError)` intact.
//! - `BRANCH-CALL-DISPATCH-WRAP@v2`:
//!   Condition: `deps.members.get(&params.identifier)` returns `Some(member)`, `params.plan_params` is `EnvelopeStagePlanParams::RecipientWrap(plan)` or `EnvelopeStagePlanParams::PairwiseWrap(plan)`, and `payload.invocation` is `EnvelopeCallInvocation::Fresh(input)` holding `EnvelopeCallInput::Wrap(wrap_input)` or `EnvelopeCallInvocation::ResumeByKey`.
//!   Decision: maps `params.plan_params` to `EnvelopeWrapParams` (`RecipientDelivery(plan)` or `PairwiseDevicePairing(plan)`) and moves `payload` (`WrapCoinsProduct` uncloned) into `EnvelopeWrapPayload` (`Fresh(wrap_input)` or `ResumeByKey`), polls `IEnvelopePort::wrap` on `member`, wraps `Ok(output)` in `EnvelopeCallOutput::Wrap(output)`, and surfaces `Err(error)` (including unconsumed `WrapCoinsProduct` move recovery) unchanged (`CR-04@v2`, `IW-05@v2`).
//!   Dependency: `BTreeMap::get` and `IEnvelopePort::wrap` from [`crate::port`].
//!   Outcome: emits the secret-free outcome event inside `"envelope_port.call"` (verified in `#[cfg(test)]` exclusively via `telemetry_capture::capture::arm` with zero local `tracing::Subscriber` or capture harness) and returns `EnvelopeCallFuture` resolving to `Ok(EnvelopeCallOutput::Wrap(output))` or propagating `Err(EnvelopeError)` intact.
//! - `BRANCH-CALL-DISPATCH-UNWRAP@v2`:
//!   Condition: `deps.members.get(&params.identifier)` returns `Some(member)`, `params.plan_params` is `EnvelopeStagePlanParams::RecipientUnwrap(plan)` or `EnvelopeStagePlanParams::PairwiseUnwrap(plan)`, and `payload.invocation` is `EnvelopeCallInvocation::Fresh(input)` holding `EnvelopeCallInput::Unwrap(unwrap_input)` or `EnvelopeCallInvocation::ResumeByKey`.
//!   Decision: maps `params.plan_params` to `EnvelopeUnwrapParams` (`RecipientDelivery(plan)` or `PairwiseDevicePairing(plan)`) and `payload` to `EnvelopeUnwrapPayload` (`Fresh(unwrap_input)` or `ResumeByKey`), polls `IEnvelopePort::unwrap` on `member`, wraps `Ok(output)` in `EnvelopeCallOutput::Unwrap(output)`, and surfaces `Err(error)` unchanged (`CR-04@v2`, `IW-05@v2`).
//!   Dependency: `BTreeMap::get` and `IEnvelopePort::unwrap` from [`crate::port`].
//!   Outcome: emits the secret-free outcome event inside `"envelope_port.call"` (verified in `#[cfg(test)]` exclusively via `telemetry_capture::capture::arm` with zero local `tracing::Subscriber` or capture harness) and returns `EnvelopeCallFuture` resolving to `Ok(EnvelopeCallOutput::Unwrap(output))` or propagating `Err(EnvelopeError)` intact.
//!
//! Branches (`EnvelopeCallInput`, `EnvelopeCallInvocation`, `EnvelopeCallOutput`, and `EnvelopeCallDeps::fmt`):
//! - `BRANCH-CALL-INPUT-AND-OUTPUT-PROJECTIONS`:
//!   Condition: any closed variant of `EnvelopeCallInput` or `EnvelopeCallOutput` is queried via `operation(&self)` or `channel_role(&self)`, or `EnvelopeCallInput` is queried via `input_forms(&self)`.
//!   Decision: exhaustive `match` projects the active `EnvelopeOperation` and `EnvelopeChannelRole`, and `input_forms(&self)` borrows `.form_descriptor()` across every slot product or `SecretWrapper` to assemble the matching `EnvelopeInputForms` variant from [`crate::declaration`] without decoding payload bytes or consuming single-use `WrapCoinsProduct`.
//!   Dependency: `SecretWrapper::form_descriptor` from [`boundary_wrappers::secret_wrapper`], `CompatibilitySuiteId::form_descriptor`, `PrincipalId::form_descriptor`, and `ParameterSetDigest::form_descriptor` from [`protocol_products::deployment_identity`], `HandshakeKeyCommitment::form_descriptor` and `PqKeyCommitment::form_descriptor` from [`protocol_products::key_commitment`], `CredentialProduct::form_descriptor` from [`protocol_products::credential_forms`], and `EnvelopePublicKeyProduct::form_descriptor`, `EnvelopeSecretKeyProduct::form_descriptor`, `PopStatementProduct::form_descriptor`, `EnvelopeProduct::form_descriptor`, and `WrapCoinsProduct::form_descriptor` from [`protocol_products::envelope_and_pop_forms`].
//!   Outcome: returns the exact `EnvelopeOperation`, `EnvelopeChannelRole`, or `EnvelopeInputForms`.
//! - `BRANCH-CALL-EXTRACT-UNCONSUMED-WRAP-COINS`:
//!   Condition: `EnvelopeCallInput::into_unconsumed_single_use_inputs(self)` or `EnvelopeCallInvocation::into_unconsumed_single_use_inputs(self)` is called across `Wrap` (`RecipientDelivery` or `PairwiseDevicePairing`) versus `GenerateKeys`, `VerifyPop`, `Unwrap`, and `ResumeByKey`.
//!   Decision: exhaustive consuming `match` moves `wrap_coins` into `EnvelopeUnconsumedSingleUseInputs::from_wrap_coins(wrap_coins)` on `Wrap` and returns `EnvelopeUnconsumedSingleUseInputs::empty()` on `GenerateKeys`, `VerifyPop`, `Unwrap`, and `ResumeByKey` without cloning or reading secret bytes (`CR-04`, `IW-05`).
//!   Dependency: `EnvelopeUnconsumedSingleUseInputs::from_wrap_coins` and `EnvelopeUnconsumedSingleUseInputs::empty` from [`crate::error`].
//!   Outcome: returns `EnvelopeUnconsumedSingleUseInputs` holding `Some(WrapCoinsProduct)` on `Wrap` and `None` on all non-single-use invocations.
//! - `BRANCH-CALL-DEPS-DEBUG-IDENTIFIERS-ONLY`:
//!   Condition: `EnvelopeCallDeps` (or `#[cfg(any(test, feature = "test-support"))]` `EnvelopeCallDepsOverrides`) is formatted via `std::fmt::Debug`.
//!   Decision: formats the ordered `BTreeMap` member keys through `EnvelopeIdentifier::name` from [`crate::declaration`] without requiring `Debug` on `dyn IEnvelopePort` or exposing concrete implementation types.
//!   Dependency: `BTreeMap::keys`, `EnvelopeIdentifier::name` from [`crate::declaration`], and `std::fmt::Formatter::debug_struct`.
//!   Outcome: writes the deterministic identifier-only `Debug` summary and returns `std::fmt::Result`.
//!
//! Branches (`EnvelopeProducerContractCheck::name`, `EnvelopeConsumerContractCheck::name`, `arb_*`, `run_envelope_producer_contract`, `run_envelope_consumer_contract`, and contract errors, `#[cfg(any(test, feature = "test-support"))]`):
//! - `BRANCH-CONTRACT-CHECK-SPELLING`:
//!   Condition: any closed variant of `EnvelopeProducerContractCheck` or `EnvelopeConsumerContractCheck` is queried via `name(self)`.
//!   Decision: exhaustive `match` maps each closed variant to its distinct canonical lowercase snake-case `&'static str` spelling.
//!   Dependency: none.
//!   Outcome: returns the variant's distinct static `&'static str` spelling.
//! - `BRANCH-PROPTEST-ACCEPTED-CALL-GENERATORS`:
//!   Condition: caller requests `arb_key_generation_seed_secret_for_material`, `arb_key_generation_seed_secret`, `arb_pairwise_secrets_payload_secret`, `arb_accepted_envelope_stage_plan_params`, `arb_accepted_generate_keys_stage_fixture`, or `arb_accepted_envelope_call_input_for_plan` for an `EnvelopeMemberDeclaration`.
//!   Decision: composes deterministic boundary-extreme and seeded interior strategies (`DerivedKeyMaterial` and `EntropyDraw` seeds at exact `32` B, exact `64` B, and `33..=63` B; `RecipientEnvelopeSecret` pairwise bundles at exact `16` B, exact `262_128` B, and interior widths; and upstream `arb_*` form builders from [`protocol_products::deployment_identity`], [`protocol_products::key_commitment`], [`protocol_products::credential_forms`], and [`protocol_products::envelope_and_pop_forms`]) across every `SuiteChainFormsIdentifier` from [`protocol_products::compatibility_suite`], `HandshakeKeyCommitmentFormDescriptor`, `PairwiseHpkeKemId`, `CredentialForm`, and `SingleUseCommitMode` from [`boundary_wrappers::single_use_wrapper`] admitted by `declaration`.
//!   Dependency: `SecretWrapper::try_new` from [`boundary_wrappers::secret_wrapper`], `build_stage_idempotency_key` from [`boundary_wrappers::idempotency_primitives`], `accept_envelope` from [`crate::acceptance`], and `arb_*` form builders from `protocol-products`.
//!   Outcome: returns the named `BoxedStrategy` alias whose emitted stage plans and `EnvelopeCallInput` tuples all pass `accept_envelope`.
//! - `BRANCH-PROPTEST-UNACCEPTED-AND-OUT-OF-BOUNDS-GENERATORS`:
//!   Condition: caller requests `arb_out_of_bounds_key_generation_seed_secret`, `arb_out_of_bounds_pairwise_secrets_payload_secret`, or `arb_unaccepted_envelope_call_case(declaration)`.
//!   Decision: composes every unaccepted closed descriptor variant, disallowed plan parameter (`SuiteChainFormsIdentifier::ChainPq` on classical `Elgamal*`, classical `HandshakeKeyCommitmentFormDescriptor` on `ChainPq`, mismatched `PairwiseHpkeKemId`, incompatible `CredentialForm`, disallowed `SingleUseCommitMode`), cross-role stage bundle, disallowed `SecretMaterialKind` (`HolderSeed` included), and just-outside-bound `31`/`65`-byte seed and `15`/`262_129`-byte pairwise-secret widths paired with the exact `EnvelopeCompositionRefusal` returned by `accept_envelope`.
//!   Dependency: `SecretWrapper::try_new` from [`boundary_wrappers::secret_wrapper`], `accept_envelope` from [`crate::acceptance`], and `arb_*_for_form` from `protocol-products`.
//!   Outcome: returns `SecretWrapperStrategy` or `EnvelopeUnacceptedCallCaseStrategy` whose emitted cases are all refused by `accept_envelope`.
//! - `BRANCH-PROPTEST-MALFORMED-CALL-GENERATORS`:
//!   Condition: caller requests `arb_malformed_envelope_call_case(declaration, plan_params)` for an accepted `EnvelopeStagePlanParams` of `declaration`.
//!   Decision: substitutes shrinking malformed product encodings from `arb_malformed_compatibility_suite_id`, `arb_malformed_principal_id`, `arb_malformed_parameter_set_digest`, `arb_malformed_handshake_key_commitment`, `arb_malformed_pq_key_commitment`, `arb_malformed_credential_product`, `arb_malformed_envelope_public_key_product`, `arb_malformed_envelope_secret_key_product`, `arb_malformed_pop_statement_product`, `arb_malformed_envelope_product`, and `arb_malformed_wrap_coins_product` into one target `EnvelopeInputSlot` at a time while preserving accepted outer `.form_descriptor()` projections.
//!   Dependency: `accept_envelope` from [`crate::acceptance`] and `arb_malformed_*` generators from [`protocol_products::deployment_identity`], [`protocol_products::key_commitment`], [`protocol_products::credential_forms`], and [`protocol_products::envelope_and_pop_forms`].
//!   Outcome: returns `EnvelopeMalformedCallCaseStrategy` emitting shrinking corrupt-encoding cases under accepted form descriptors.
//! - `BRANCH-PRODUCER-CONTRACT-PRECONDITION-OR-COVERAGE-REFUSAL`:
//!   Condition: `run_envelope_producer_contract` is invoked where `params.declaration.identifier()` is absent from `deps.call_deps.members`, `params.generated_cases_per_plan` lies outside `1..=MAX_GENERATED_CONTRACT_CASES_PER_CHECK`, `payload.accepted_stage_fixtures` omits any accepted `EnvelopeStagePlanParams` combination or exact declared byte-length bound (`32` B / `64` B seeds across `DerivedKeyMaterial` and `EntropyDraw`, and `16` B / `262_128` B `RecipientEnvelopeSecret` bundles on `PairwiseDevicePairing`), or any supplied fixture fails `accept_envelope`.
//!   Decision: validates runner bounds, member registration, complete accepted-plan and declared-bound coverage, and `accept_envelope` admission ahead of seeded `proptest` execution.
//!   Dependency: `BTreeMap::contains_key`, `EnvelopeMemberDeclaration` projections from [`crate::declaration`], and `accept_envelope` from [`crate::acceptance`].
//!   Outcome: returns `Err(EnvelopeProducerContractError::UnregisteredDeclarationMember { .. })`, `Err(EnvelopeProducerContractError::GeneratedCasesCountOutOfBounds { .. })`, `Err(EnvelopeProducerContractError::MissingRequiredAcceptedPlan { .. })`, `Err(EnvelopeProducerContractError::MissingDeclaredBoundFixture { .. })`, or `Err(EnvelopeProducerContractError::FixtureRejectedByAcceptance { .. })`.
//! - `BRANCH-PRODUCER-CONTRACT-VIOLATION`:
//!   Condition: during persisted-regression replay, `payload.accepted_stage_fixtures` evaluation, or seeded `proptest` `GenerateKeys` execution (`FileFailurePersistence::SourceParallel("proptest-regressions")`) in `run_envelope_producer_contract`, `call_envelope` exceeds `MAX_CONTRACT_FUTURE_POLLS`, returns `Err(error)`, mismatches expected `(EnvelopeOperation, EnvelopeChannelRole)`, overflows a checked case counter, or emits an output failing `decode_receipt`, secret custody class (`expose_for_custody`), pairwise `16..=262_128`-byte bounds, `VerifiedPopFormDescriptor` equality, or `SingleUseCommitReceipt` scope/mode agreement against the `EnvelopeOutputForms` computed by `accept_envelope`.
//!   Decision: drives `call_envelope` via bounded pure-`std` `std::task::Wake` polling, records `Some(Box<EnvelopeProducerRegressionCase>)` from any shrunk failing `proptest` sample (and `None` when a caller-supplied move-only fixture or regression was consumed by `call_envelope`), and fails closed without naming any producer-consumer stage pair.
//!   Dependency: `call_envelope`, `accept_envelope` from [`crate::acceptance`], `decode_receipt` and `expose_for_custody` across [`boundary_wrappers::secret_wrapper`], [`protocol_products::deployment_identity`], [`protocol_products::key_commitment`], [`protocol_products::credential_forms`], and [`protocol_products::envelope_and_pop_forms`], `u32::checked_add`, and `usize::checked_add`.
//!   Outcome: returns `Err(EnvelopeProducerContractError)` naming the violated `EnvelopeProducerContractCheck` and carrying any minimized regression or underlying error intact.
//! - `BRANCH-PRODUCER-CONTRACT-SUCCESS`:
//!   Condition: `deps.call_deps` registers `params.declaration.identifier()`, `params.generated_cases_per_plan` lies within `1..=MAX_GENERATED_CONTRACT_CASES_PER_CHECK`, `payload.accepted_stage_fixtures` covers every accepted `EnvelopeStagePlanParams` combination and exact declared bound, and every replayed regression, accepted fixture, and seeded `proptest` `GenerateKeys` sample resolves through `call_envelope` to an output passing `decode_receipt`, custody-class, `VerifiedPopFormDescriptor`, and `SingleUseCommitReceipt` conformance for the `EnvelopeOutputForms` computed by `accept_envelope`.
//!   Decision: tallies verified check and case counts using checked `usize::checked_add`.
//!   Dependency: `call_envelope`, `accept_envelope` from [`crate::acceptance`], upstream `decode_receipt` / `expose_for_custody` conformance checks, and `usize::checked_add`.
//!   Outcome: returns `Ok(EnvelopeProducerContractSuccessReturn { member: params.declaration.identifier(), verified_checks_count, verified_cases_count })`.
//! - `BRANCH-CONSUMER-CONTRACT-PRECONDITION-OR-COVERAGE-REFUSAL`:
//!   Condition: `run_envelope_consumer_contract` is invoked where `params.declaration.identifier()` is absent from `deps.call_deps.members`, `params.generated_cases_per_slot` lies outside `1..=MAX_GENERATED_CONTRACT_CASES_PER_CHECK`, `payload.accepted_stage_fixtures` omits any accepted `EnvelopeStagePlanParams` combination or exact declared byte-length bound (`32` B / `64` B seeds and, on `PairwiseDevicePairing`, `16` B / `262_128` B pairwise secret bundles), or any supplied accepted fixture fails `accept_envelope`.
//!   Decision: validates runner bounds, member registration, complete accepted-plan and declared-bound fixture coverage, and `accept_envelope` admission ahead of negative and malformed-encoding checks.
//!   Dependency: `BTreeMap::contains_key`, `EnvelopeMemberDeclaration` projections from [`crate::declaration`], and `accept_envelope` from [`crate::acceptance`].
//!   Outcome: returns `Err(EnvelopeConsumerContractError::UnregisteredDeclarationMember { .. })`, `Err(EnvelopeConsumerContractError::GeneratedCasesCountOutOfBounds { .. })`, `Err(EnvelopeConsumerContractError::MissingRequiredAcceptedPlan { .. })`, `Err(EnvelopeConsumerContractError::MissingDeclaredBoundFixture { .. })`, or `Err(EnvelopeConsumerContractError::FixtureRejectedByAcceptance { .. })`.
//! - `BRANCH-CONSUMER-CONTRACT-VIOLATION`:
//!   Condition: during persisted-regression replay or seeded `proptest` execution (`FileFailurePersistence::SourceParallel("proptest-regressions")`) in `run_envelope_consumer_contract`, `call_envelope` exceeds `MAX_CONTRACT_FUTURE_POLLS`, refuses an accepted input or exact-bound fixture, overflows a checked counter, accepts an unselected identifier, mismatched operation, `ResumeByKey` invocation, unaccepted closed descriptor variant, just-outside-bound (`31`/`65` B seed or `15`/`262_129` B pairwise-secret) descriptor, or malformed encoding, returns a non-`ValueRefusal` disposition or unexpected `Option<EnvelopeRefusalKind>` (`Some(UnselectedIdentifier)` on unselected identifiers, `Some(ReceiptFormRefusal)` on pre-decode receipt/operation/resume refusals, or `None` via `EnvelopeCauseKind::MemberSource` on malformed encodings), or fails to return uncorrupted `WrapCoinsProduct` by move on a refused `Wrap` call.
//!   Decision: drives `call_envelope` via bounded pure-`std` `std::task::Wake` polling (narrowing `EnvelopeCallDeps` to omit `unselected_identifier` on `UnselectedIdentifierRefused`), fingerprints `WrapCoinsProduct` via `WrapCoinsProduct::keyed_digest` ahead of each negative `Wrap` call and compares it against `EnvelopeError::into_unconsumed_wrap_coins`, records `Some(Box<EnvelopeConsumerRegressionCase>)` on shrunk `proptest` failures (and `None` when a move-only regression or deterministic check consumed its input), and fails closed.
//!   Dependency: `call_envelope`, `accept_envelope` from [`crate::acceptance`], `EnvelopeError` accessors and `into_unconsumed_wrap_coins` from [`crate::error`], `WrapCoinsProduct::keyed_digest` from [`protocol_products::envelope_and_pop_forms`], `arb_unaccepted_envelope_call_case`, `arb_malformed_envelope_call_case`, `u32::checked_add`, and `usize::checked_add`.
//!   Outcome: returns `Err(EnvelopeConsumerContractError)` naming the violated `EnvelopeConsumerContractCheck` and carrying any minimized regression or underlying error intact.
//! - `BRANCH-CONSUMER-CONTRACT-SUCCESS`:
//!   Condition: every replayed regression, every accepted form and multi-input combination (including exact declared lower and upper bounds), every `UnselectedIdentifier` (`Some(UnselectedIdentifier)`), `OperationMismatch` (`Some(ReceiptFormRefusal)`), and `ResumeByKey` (`Some(ReceiptFormRefusal)`) refusal, every unaccepted closed descriptor variant and just-outside-bound refusal (`Some(ReceiptFormRefusal)`), and every shrinking malformed-encoding sample under accepted form descriptors (`None` via `EnvelopeCauseKind::MemberSource`) returns `EnvelopeDisposition::ValueRefusal` with `WrapCoinsProduct::keyed_digest`-verified move recovery of unconsumed `WrapCoinsProduct` on every refused `Wrap` call.
//!   Decision: tallies verified check and case counts using checked `usize::checked_add`.
//!   Dependency: `call_envelope`, `accept_envelope` from [`crate::acceptance`], `EnvelopeError::into_unconsumed_wrap_coins` from [`crate::error`], `WrapCoinsProduct::keyed_digest` from [`protocol_products::envelope_and_pop_forms`], `arb_unaccepted_envelope_call_case`, `arb_malformed_envelope_call_case`, and `usize::checked_add`.
//!   Outcome: returns `Ok(EnvelopeConsumerContractSuccessReturn { member: params.declaration.identifier(), verified_checks_count, verified_cases_count })`.
//! - `BRANCH-CONTRACT-ERROR-DISPLAY-AND-SOURCE`:
//!   Condition: `EnvelopeOutputConformanceFailure`, `EnvelopeProducerContractError`, or `EnvelopeConsumerContractError` is formatted via `std::fmt::Display` or queried via `std::error::Error::source`.
//!   Decision: exhaustive `match` formats secret-free diagnostics through `name()` on closed identifiers and form descriptors (never raw secret bytes), surfaces `Some(inner)` on variants carrying `EnvelopeError`, `EnvelopeCompositionRefusal`, `EnvelopeOutputConformanceFailure`, `SecretWrapperError`, `EnvelopeFormsError`, `CredentialFormsError`, `DeploymentIdentityError`, or `KeyCommitmentError`, and returns `None` on direct precondition, coverage, timeout, counter-overflow, conformance-mismatch, and unexpected-acceptance variants.
//!   Dependency: `name()` on closed identifiers and descriptors across [`crate::declaration`], [`crate::error`], [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`protocol_products::deployment_identity`], [`protocol_products::key_commitment`], [`protocol_products::credential_forms`], [`protocol_products::envelope_and_pop_forms`], and [`protocol_products::compatibility_suite`], inner error `Display`/`Error` implementations, and `std::fmt::Formatter::write_fmt`.
//!   Outcome: `fmt` writes the secret-free diagnostic message and returns `std::fmt::Result`, and `source` returns `Option<&(dyn std::error::Error + 'static)>`.
//!
//! Branches (canonical closed-set ordering across `EnvelopeCallParams` and `#[cfg(any(test, feature = "test-support"))]` `EnvelopeProducerContractCheck` and `EnvelopeConsumerContractCheck`):
//! - `BRANCH-CLOSED-SET-ORDER`:
//!   Condition: `EnvelopeCallParams` values or closed-set members of `#[cfg(any(test, feature = "test-support"))]` `EnvelopeProducerContractCheck` and `EnvelopeConsumerContractCheck` are compared via `PartialOrd` / `Ord` or collected into `BTreeSet`.
//!   Decision: derived `Ord` orders `EnvelopeProducerContractCheck` and `EnvelopeConsumerContractCheck` strictly in ascending declaration order matching their `ALL` slices, and orders `EnvelopeCallParams` deterministically by `identifier` then `plan_params`.
//!   Dependency: none.
//!   Outcome: every `ALL` slice is strictly ascending under `Ord`, collecting reversed `ALL` into `BTreeSet` reproduces `ALL`, and `EnvelopeCallParams` orders deterministically by `identifier` then `plan_params`.

mod call_impl;
mod interface;
#[cfg(any(test, feature = "test-support"))]
mod interface_contract;
#[cfg(any(test, feature = "test-support"))]
mod mock;
#[cfg(any(test, feature = "test-support"))]
mod mock_consumer_preconditions;
#[cfg(any(test, feature = "test-support"))]
mod mock_consumer_runner;
#[cfg(any(test, feature = "test-support"))]
mod mock_contract_builders;
#[cfg(any(test, feature = "test-support"))]
mod mock_contract_errors;
#[cfg(any(test, feature = "test-support"))]
mod mock_producer_runner;
#[cfg(any(test, feature = "test-support"))]
mod mock_proptest_accepted;
#[cfg(any(test, feature = "test-support"))]
mod mock_proptest_malformed;
#[cfg(any(test, feature = "test-support"))]
mod mock_proptest_malformed_wrap_unwrap;
#[cfg(any(test, feature = "test-support"))]
mod mock_proptest_strategies;
#[cfg(any(test, feature = "test-support"))]
mod mock_proptest_unaccepted;
#[cfg(any(test, feature = "test-support"))]
mod mock_proptest_unaccepted_bounds;
#[cfg(any(test, feature = "test-support"))]
mod mock_runner_common;
mod telemetry;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_consumer_contract;
#[cfg(test)]
mod test_consumer_contract_violations;
#[cfg(test)]
mod test_contract_errors;
#[cfg(test)]
mod test_dispatch_wrap_unwrap;
#[cfg(test)]
mod test_producer_contract;
#[cfg(test)]
mod test_producer_contract_violations;
#[cfg(test)]
mod test_projections_and_order;
#[cfg(test)]
mod test_proptest_and_errors;
#[cfg(test)]
mod test_support_port;
#[cfg(test)]
mod test_support_port_verify_pop;
#[cfg(test)]
mod test_support_port_wrap_unwrap;
#[cfg(test)]
mod test_telemetry;
#[cfg(test)]
mod test_telemetry_errors;
#[cfg(test)]
mod test_telemetry_harness;
#[cfg(test)]
mod test_telemetry_outcomes;

pub use self::interface::{
    CallEnvelopeFn, EnvelopeCallDeps, EnvelopeCallFuture, EnvelopeCallInput,
    EnvelopeCallInvocation, EnvelopeCallOutput, EnvelopeCallParams, EnvelopeCallPayload,
    EnvelopeCallReturn, EnvelopeMemberMap, EnvelopePortHandle,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::interface::{
    DEFAULT_GENERATED_CONTRACT_CASES_PER_CHECK, EnvelopeAcceptedGenerateKeysFixtureStrategy,
    EnvelopeAcceptedStageFixture, EnvelopeCallInputStrategy, EnvelopeConsumerContractCheck,
    EnvelopeConsumerContractDeps, EnvelopeConsumerContractError, EnvelopeConsumerContractFn,
    EnvelopeConsumerContractParams, EnvelopeConsumerContractPayload,
    EnvelopeConsumerContractReturn, EnvelopeConsumerContractSuccessReturn,
    EnvelopeConsumerRegressionCase, EnvelopeConsumerRegressionSample, EnvelopeMalformedCallCase,
    EnvelopeMalformedCallCaseStrategy, EnvelopeOutputConformanceFailure,
    EnvelopeProducerContractCheck, EnvelopeProducerContractDeps, EnvelopeProducerContractError,
    EnvelopeProducerContractFn, EnvelopeProducerContractParams, EnvelopeProducerContractPayload,
    EnvelopeProducerContractReturn, EnvelopeProducerContractSuccessReturn,
    EnvelopeProducerRegressionCase, EnvelopeStagePlanParamsStrategy, EnvelopeUnacceptedCallCase,
    EnvelopeUnacceptedCallCaseStrategy, MAX_CONTRACT_FUTURE_POLLS,
    MAX_GENERATED_CONTRACT_CASES_PER_CHECK, SecretWrapperStrategy,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock::{
    EnvelopeAcceptedStageFixtureOverrides, EnvelopeCallDepsOverrides, EnvelopeCallParamsOverrides,
    EnvelopeCallPayloadOverrides, EnvelopeConsumerContractDepsOverrides,
    EnvelopeConsumerContractParamsOverrides, EnvelopeConsumerContractPayloadOverrides,
    EnvelopeConsumerContractSuccessReturnOverrides, EnvelopeConsumerRegressionCaseOverrides,
    EnvelopeMalformedCallCaseOverrides, EnvelopeProducerContractDepsOverrides,
    EnvelopeProducerContractParamsOverrides, EnvelopeProducerContractPayloadOverrides,
    EnvelopeProducerContractSuccessReturnOverrides, EnvelopeProducerRegressionCaseOverrides,
    EnvelopeUnacceptedCallCaseOverrides, arb_accepted_envelope_call_input_for_plan,
    arb_accepted_envelope_stage_plan_params, arb_accepted_generate_keys_stage_fixture,
    arb_key_generation_seed_secret, arb_key_generation_seed_secret_for_material,
    arb_malformed_envelope_call_case, arb_out_of_bounds_key_generation_seed_secret,
    arb_out_of_bounds_pairwise_secrets_payload_secret, arb_pairwise_secrets_payload_secret,
    arb_unaccepted_envelope_call_case, build_envelope_accepted_stage_fixture,
    build_envelope_call_deps, build_envelope_call_params, build_envelope_call_payload,
    build_envelope_consumer_contract_deps, build_envelope_consumer_contract_params,
    build_envelope_consumer_contract_payload, build_envelope_consumer_contract_success_return,
    build_envelope_consumer_regression_case, build_envelope_malformed_call_case,
    build_envelope_producer_contract_deps, build_envelope_producer_contract_params,
    build_envelope_producer_contract_payload, build_envelope_producer_contract_success_return,
    build_envelope_producer_regression_case, build_envelope_unaccepted_call_case,
    mock_call_envelope, mock_run_envelope_consumer_contract, mock_run_envelope_producer_contract,
    run_envelope_consumer_contract, run_envelope_producer_contract,
};

use tracing::Instrument;

use self::call_impl::dispatch_envelope_member;
use self::telemetry::{TelemetryTimer, build_envelope_call_span, emit_envelope_call_outcome_event};
use crate::error::{EnvelopeError, EnvelopeInfallibleErrorCause, EnvelopeInfallibleErrorParams};

/// Dispatches a stage envelope invocation through the constructed [`crate::port::IEnvelopePort`] member keyed by `params.identifier` in `deps.members`, refusing unselected identifiers and cross-operation `(params.plan_params, payload.invocation)` pairs infallibly via [`EnvelopeError::new`] while preserving unconsumed move-only `WrapCoinsProduct` inputs (`CR-04`, `IW-05`).
///
/// # Examples
///
/// ```
/// // Covers: CR-04, IW-05, BRANCH-CALL-REFUSE-UNSELECTED-IDENTIFIER, BRANCH-CALL-REFUSE-OPERATION-MISMATCH, BRANCH-CALL-DISPATCH-WRAP
/// // Contract: call_envelope refuses unselected identifiers and cross-operation payloads infallibly via EnvelopeError::new while preserving move-only WrapCoinsProduct for reuse, and dispatches matched Wrap payloads to the selected IEnvelopePort member.
/// // Arrange: an EnvelopeCallDeps registering a Q17g MlKem1024 IEnvelopePort member, a single move-only MlKem1024PairwiseSecretSync WrapCoinsProduct, an unselected MlKem1024P384 Wrap call, a mismatched PairwiseGenerateKeys plan call, and an admitted MlKem1024 PairwiseWrap call.
/// // Act: poll call_envelope on the unselected member, recover WrapCoinsProduct by move, poll call_envelope on the mismatched operation, recover WrapCoinsProduct again by move, and poll call_envelope on the admitted MlKem1024 PairwiseWrap call.
/// // Assert: unselected call equals whole ValueRefusal UnselectedIdentifier EnvelopeError, mismatched call equals whole ValueRefusal OperationMismatch EnvelopeError, both recover single-use MlKem1024PairwiseSecretSync WrapCoinsProduct intact by move without cloning, and the final admitted call emits MlKem1024PairwiseSecretSync with OutputEmission Unscoped commit receipt.
/// use std::collections::BTreeMap;
/// use std::future::ready;
/// use std::sync::Arc;
/// use std::task::{Context, Poll, Waker};
///
/// use boundary_wrappers::idempotency_primitives::{
///     CORRELATION_ID_BYTE_LENGTH, IdempotencyScopeKind, STAGE_IDENTITY_DIGEST_BYTE_LENGTH,
///     StageIdempotencyKey, StageIdempotencyKeyConstructorParams,
/// };
/// use boundary_wrappers::secret_wrapper::{
///     SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParams,
/// };
/// use boundary_wrappers::single_use_wrapper::{
///     SingleUseCommitMode, SingleUseCommitParams, SingleUseScope,
/// };
/// use envelope_port::call::{
///     EnvelopeCallDeps, EnvelopeCallInput, EnvelopeCallInvocation, EnvelopeCallOutput,
///     EnvelopeCallParams, EnvelopeCallPayload, EnvelopeMemberMap, call_envelope,
/// };
/// use envelope_port::declaration::{
///     EnvelopeIdentifier, EnvelopeOperation, EnvelopeStagePlanParams,
///     MIN_PAIRWISE_PLAINTEXT_SECRETS_BYTES, PairwiseGenerateKeysPlanParams, PairwiseHpkeKemId,
///     PairwiseWrapPlanParams,
/// };
/// use envelope_port::error::{
///     EnvelopeError, EnvelopeInfallibleErrorCause, EnvelopeInfallibleErrorParams,
///     EnvelopeReceiptRefusalReason, EnvelopeUnconsumedSingleUseInputs,
/// };
/// use envelope_port::port::{
///     EnvelopeGenerateKeysCallFuture, EnvelopeGenerateKeysParams, EnvelopeGenerateKeysPayload,
///     EnvelopeUnwrapCallFuture, EnvelopeUnwrapParams, EnvelopeUnwrapPayload,
///     EnvelopeVerifyPopCallFuture, EnvelopeVerifyPopParams, EnvelopeVerifyPopPayload,
///     EnvelopeWrapCallFuture, EnvelopeWrapInput, EnvelopeWrapInvocation, EnvelopeWrapOutput,
///     EnvelopeWrapParams, EnvelopeWrapPayload, EnvelopeWrapPlanParams, IEnvelopePort,
///     PairwiseWrapInput, PairwiseWrapOutput,
/// };
/// use protocol_products::deployment_identity::BYTES64_IDENTIFIER_BYTES;
/// use protocol_products::envelope_and_pop_forms::{
///     AES_256_GCM_NONCE_BYTES, EnvelopeProduct, EnvelopeProductConstructorParams,
///     EnvelopeProductFormDescriptor, EnvelopePublicKeyFormDescriptor, EnvelopePublicKeyProduct,
///     EnvelopePublicKeyProductConstructorParams, EnvelopePublicKeyView, EnvelopeView,
///     FIPS203_ML_KEM_1024_CIPHERTEXT_BYTES, FIPS203_ML_KEM_1024_ENCAPSULATION_KEY_BYTES,
///     FIPS203_ML_KEM_1024_HEDGED_COIN_M_BYTES, MIN_PAIRWISE_WRAPPED_ENVELOPE_SECRETS_BYTES,
///     MlKem1024PairwiseEnvelopeView, MlKem1024PairwisePublicKeyView,
///     MlKem1024PairwiseWrapCoinsView, WrapCoinsFormDescriptor, WrapCoinsProduct,
///     WrapCoinsProductConstructorParams, WrapCoinsView,
/// };
/// use protocol_products::key_commitment::{
///     InitialPqKeyCommitmentView, PqKeyCommitment, PqKeyCommitmentConstructorParams,
///     PqKeyCommitmentFormDescriptor, PqKeyCommitmentView, SignatureSchemeId,
/// };
///
/// struct DocMlKemPort {
///     canned_envelope: EnvelopeProduct,
/// }
///
/// impl DocMlKemPort {
///     fn unsupported(operation: EnvelopeOperation) -> EnvelopeError {
///         EnvelopeError::new(EnvelopeInfallibleErrorParams::ValueRefusal {
///             cause: EnvelopeInfallibleErrorCause::ReceiptFormRefusal {
///                 reason: EnvelopeReceiptRefusalReason::UnsupportedKeyOnlyResume { operation },
///             },
///             unconsumed_single_use_inputs: EnvelopeUnconsumedSingleUseInputs::empty(),
///         })
///     }
/// }
///
/// impl IEnvelopePort for DocMlKemPort {
///     fn generate_keys<'a>(&'a self, _p: EnvelopeGenerateKeysParams, _pl: EnvelopeGenerateKeysPayload) -> EnvelopeGenerateKeysCallFuture<'a> {
///         Box::pin(ready(Err(Self::unsupported(EnvelopeOperation::GenerateKeys))))
///     }
///     fn verify_pop<'a>(&'a self, _p: EnvelopeVerifyPopParams, _pl: EnvelopeVerifyPopPayload) -> EnvelopeVerifyPopCallFuture<'a> {
///         Box::pin(ready(Err(Self::unsupported(EnvelopeOperation::VerifyPop))))
///     }
///     fn wrap<'a>(&'a self, params: EnvelopeWrapParams, payload: EnvelopeWrapPayload) -> EnvelopeWrapCallFuture<'a> {
///         let wrapped_envelope = self.canned_envelope.clone();
///         let result = match (params.plan_params, payload.invocation) {
///             (EnvelopeWrapPlanParams::PairwiseDevicePairing(plan), EnvelopeWrapInvocation::Fresh(boxed_wrap)) => match *boxed_wrap {
///                 EnvelopeWrapInput::PairwiseDevicePairing(pw) => match pw.wrap_coins.commit(SingleUseCommitParams { mode: plan.commit_mode }) {
///                     Ok(wrap_coins_commit_receipt) => Ok(EnvelopeWrapOutput::PairwiseDevicePairing(PairwiseWrapOutput { wrapped_envelope, wrap_coins_commit_receipt })),
///                     Err(err) => Err(EnvelopeError::new(EnvelopeInfallibleErrorParams::ValueRefusal {
///                         cause: EnvelopeInfallibleErrorCause::MemberSource(Box::new(err)),
///                         unconsumed_single_use_inputs: EnvelopeUnconsumedSingleUseInputs::empty(),
///                     })),
///                 },
///                 EnvelopeWrapInput::RecipientDelivery(_) => Err(Self::unsupported(EnvelopeOperation::Wrap)),
///             },
///             (EnvelopeWrapPlanParams::RecipientDelivery(_) | EnvelopeWrapPlanParams::PairwiseDevicePairing(_), EnvelopeWrapInvocation::Fresh(_) | EnvelopeWrapInvocation::ResumeByKey) => {
///                 Err(Self::unsupported(EnvelopeOperation::Wrap))
///             }
///         };
///         Box::pin(ready(result))
///     }
///     fn unwrap<'a>(&'a self, _p: EnvelopeUnwrapParams, _pl: EnvelopeUnwrapPayload) -> EnvelopeUnwrapCallFuture<'a> {
///         Box::pin(ready(Err(Self::unsupported(EnvelopeOperation::Unwrap))))
///     }
/// }
///
/// // Arrange
/// let make_anchor = |fill: u8| {
///     PqKeyCommitment::try_new(PqKeyCommitmentConstructorParams {
///         form_descriptor: PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
///         view: PqKeyCommitmentView::InitialAnchor(InitialPqKeyCommitmentView {
///             scheme_id: SignatureSchemeId::MlDsa87,
///             commitment: [fill; BYTES64_IDENTIFIER_BYTES],
///         }),
///     })
/// };
/// let root_anchor = make_anchor(0xBD)?;
/// let reader_anchor = make_anchor(0xAC)?;
/// let pairwise_pk = EnvelopePublicKeyProduct::try_new(
///     EnvelopePublicKeyProductConstructorParams {
///         form_descriptor: EnvelopePublicKeyFormDescriptor::MlKem1024PairwiseEphemeral,
///         view: EnvelopePublicKeyView::MlKem1024PairwiseEphemeral(
///             MlKem1024PairwisePublicKeyView {
///                 reader_pq_key_commitment: reader_anchor.clone(),
///                 encapsulation_key_ek: vec![
///                     0x01_u8;
///                     FIPS203_ML_KEM_1024_ENCAPSULATION_KEY_BYTES
///                 ],
///             },
///         ),
///     },
/// )?;
/// let canned_envelope = EnvelopeProduct::try_new(EnvelopeProductConstructorParams {
///     form_descriptor: EnvelopeProductFormDescriptor::MlKem1024PairwiseSecretSync,
///     view: EnvelopeView::MlKem1024PairwiseSecretSync(MlKem1024PairwiseEnvelopeView {
///         root_pq_key_commitment: root_anchor.clone(),
///         reader_pq_key_commitment: reader_anchor.clone(),
///         transcript_digest: [0x54_u8; BYTES64_IDENTIFIER_BYTES],
///         mlkem_ciphertext_ct: vec![0x65_u8; FIPS203_ML_KEM_1024_CIPHERTEXT_BYTES],
///         aes_gcm_nonce: [0x76_u8; AES_256_GCM_NONCE_BYTES],
///         wrapped_envelope_secrets_ciphertext: vec![
///             0x87_u8;
///             MIN_PAIRWISE_WRAPPED_ENVELOPE_SECRETS_BYTES
///         ],
///     }),
/// })?;
/// let mut members: EnvelopeMemberMap = BTreeMap::new();
/// members.insert(
///     EnvelopeIdentifier::MlKem1024,
///     Arc::new(DocMlKemPort { canned_envelope }),
/// );
/// let deps = EnvelopeCallDeps { members };
/// let idempotency_key = StageIdempotencyKey::try_new(StageIdempotencyKeyConstructorParams {
///     scope_kind: IdempotencyScopeKind::StageExecution,
///     correlation_id: [0x11_u8; CORRELATION_ID_BYTE_LENGTH],
///     stage_identity_digest: [0x22_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH],
///     issued_at_unix_millis: 1_700_000_000_000,
/// })?;
/// let secrets = SecretWrapper::try_new(SecretWrapperConstructorParams {
///     form_descriptor: SecretFormDescriptor::RecipientEnvelopeSecret {
///         declared_byte_length: MIN_PAIRWISE_PLAINTEXT_SECRETS_BYTES,
///     },
///     secret_bytes: vec![0x42_u8; MIN_PAIRWISE_PLAINTEXT_SECRETS_BYTES],
/// })?;
/// let coin_secret = SecretWrapper::try_new(SecretWrapperConstructorParams {
///     form_descriptor: SecretFormDescriptor::EphemeralPairingSecret {
///         declared_byte_length: FIPS203_ML_KEM_1024_HEDGED_COIN_M_BYTES,
///     },
///     secret_bytes: vec![0xCC_u8; FIPS203_ML_KEM_1024_HEDGED_COIN_M_BYTES],
/// })?;
/// let make_wrap_coins = || {
///     WrapCoinsProduct::try_new(WrapCoinsProductConstructorParams {
///         form_descriptor: WrapCoinsFormDescriptor::MlKem1024PairwiseSecretSync,
///         view: WrapCoinsView::MlKem1024PairwiseSecretSync(MlKem1024PairwiseWrapCoinsView {
///             transcript_digest: [0x98_u8; BYTES64_IDENTIFIER_BYTES],
///             hedged_mlkem_coin_m: coin_secret.clone(),
///         }),
///     })
/// };
/// let wrap_coins = make_wrap_coins()?;
/// let expected_unselected_err = EnvelopeError::new(EnvelopeInfallibleErrorParams::ValueRefusal {
///     cause: EnvelopeInfallibleErrorCause::UnselectedIdentifier {
///         identifier: EnvelopeIdentifier::MlKem1024P384,
///     },
///     unconsumed_single_use_inputs: EnvelopeUnconsumedSingleUseInputs::from_wrap_coins(
///         make_wrap_coins()?,
///     ),
/// });
/// let expected_mismatch_err = EnvelopeError::new(EnvelopeInfallibleErrorParams::ValueRefusal {
///     cause: EnvelopeInfallibleErrorCause::ReceiptFormRefusal {
///         reason: EnvelopeReceiptRefusalReason::OperationMismatch {
///             expected_operation: EnvelopeOperation::GenerateKeys,
///             received_operation: EnvelopeOperation::Wrap,
///         },
///     },
///     unconsumed_single_use_inputs: EnvelopeUnconsumedSingleUseInputs::from_wrap_coins(
///         make_wrap_coins()?,
///     ),
/// });
/// let wrap_plan = EnvelopeStagePlanParams::PairwiseWrap(PairwiseWrapPlanParams {
///     hpke_kem_id: PairwiseHpkeKemId::PureMlKem1024,
///     commit_mode: SingleUseCommitMode::OutputEmission,
/// });
/// let make_wrap_payload = |coins: WrapCoinsProduct| EnvelopeCallPayload {
///     idempotency_key,
///     invocation: EnvelopeCallInvocation::Fresh(Box::new(EnvelopeCallInput::Wrap(Box::new(
///         EnvelopeWrapInput::PairwiseDevicePairing(PairwiseWrapInput {
///             recipient_public_key: pairwise_pk.clone(),
///             root_pq_anchor: root_anchor.clone(),
///             reader_pq_anchor: reader_anchor.clone(),
///             pairwise_secrets_payload: secrets.clone(),
///             wrap_coins: coins,
///         }),
///     )))),
/// };
/// let mut cx = Context::from_waker(Waker::noop());
///
/// // Act
/// let mut unselected_fut = call_envelope(
///     &deps,
///     EnvelopeCallParams {
///         identifier: EnvelopeIdentifier::MlKem1024P384,
///         plan_params: wrap_plan,
///     },
///     make_wrap_payload(wrap_coins),
/// );
/// let Poll::Ready(Err(unselected_err)) = unselected_fut.as_mut().poll(&mut cx) else {
///     return Err("expected UnselectedIdentifier refusal".into());
/// };
/// assert_eq!(unselected_err, expected_unselected_err);
/// let coins_after_unselected = unselected_err
///     .into_unconsumed_wrap_coins()
///     .ok_or("expected recovered WrapCoinsProduct after UnselectedIdentifier")?;
/// let recovered_first_form = coins_after_unselected.form_descriptor();
///
/// let mut mismatch_fut = call_envelope(
///     &deps,
///     EnvelopeCallParams {
///         identifier: EnvelopeIdentifier::MlKem1024,
///         plan_params: EnvelopeStagePlanParams::PairwiseGenerateKeys(
///             PairwiseGenerateKeysPlanParams {
///                 hpke_kem_id: PairwiseHpkeKemId::PureMlKem1024,
///             },
///         ),
///     },
///     make_wrap_payload(coins_after_unselected),
/// );
/// let Poll::Ready(Err(mismatch_err)) = mismatch_fut.as_mut().poll(&mut cx) else {
///     return Err("expected OperationMismatch refusal".into());
/// };
/// assert_eq!(mismatch_err, expected_mismatch_err);
/// let coins_after_mismatch = mismatch_err
///     .into_unconsumed_wrap_coins()
///     .ok_or("expected recovered WrapCoinsProduct after OperationMismatch")?;
/// let recovered_second_form = coins_after_mismatch.form_descriptor();
///
/// let mut admitted_fut = call_envelope(
///     &deps,
///     EnvelopeCallParams {
///         identifier: EnvelopeIdentifier::MlKem1024,
///         plan_params: wrap_plan,
///     },
///     make_wrap_payload(coins_after_mismatch),
/// );
/// let Poll::Ready(Ok(EnvelopeCallOutput::Wrap(EnvelopeWrapOutput::PairwiseDevicePairing(out)))) =
///     admitted_fut.as_mut().poll(&mut cx)
/// else {
///     return Err("expected admitted PairwiseWrap output".into());
/// };
///
/// // Assert
/// assert_eq!(recovered_first_form, WrapCoinsFormDescriptor::MlKem1024PairwiseSecretSync);
/// assert_eq!(recovered_second_form, WrapCoinsFormDescriptor::MlKem1024PairwiseSecretSync);
/// assert_eq!(
///     out.wrapped_envelope.form_descriptor(),
///     EnvelopeProductFormDescriptor::MlKem1024PairwiseSecretSync
/// );
/// assert_eq!(out.wrap_coins_commit_receipt.commit_mode, SingleUseCommitMode::OutputEmission);
/// assert_eq!(out.wrap_coins_commit_receipt.form_descriptor.scope(), SingleUseScope::Unscoped);
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub fn call_envelope<'a>(
    deps: &'a EnvelopeCallDeps,
    params: EnvelopeCallParams,
    payload: EnvelopeCallPayload,
) -> EnvelopeCallFuture<'a> {
    let span = build_envelope_call_span(&params, &payload);
    let selected_member = deps.members.get(&params.identifier);
    Box::pin(
        async move {
            let timer = TelemetryTimer::start();
            let outcome = match selected_member {
                None => {
                    let unconsumed_single_use_inputs =
                        payload.invocation.into_unconsumed_single_use_inputs();
                    Err(EnvelopeError::new(
                        EnvelopeInfallibleErrorParams::ValueRefusal {
                            cause: EnvelopeInfallibleErrorCause::UnselectedIdentifier {
                                identifier: params.identifier,
                            },
                            unconsumed_single_use_inputs,
                        },
                    ))
                }
                Some(member) => dispatch_envelope_member(member, params.plan_params, payload).await,
            };
            emit_envelope_call_outcome_event(timer.elapsed_micros(), &outcome);
            outcome
        }
        .instrument(span),
    )
}
