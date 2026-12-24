//! Single `kdf-port` family call entrypoint for domain-separated off-chain key derivation and dual-PRF combiner execution alongside `test-support` form generators and reusable producer and consumer contract runners over [`crate::declaration`], [`crate::error`], [`crate::port`], [`crate::acceptance`], [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`boundary_wrappers::idempotency_primitives`], [`protocol_products::deployment_identity`], [`protocol_products::piece_geometry`], [`protocol_products::credential_forms`], and [`protocol_products::capsule_and_key_forms`].
//!
//! This entry folder of `kdf-port` owns the sole family call function `call_kdf` through which application stages, cryptographic concretes making inner KDF calls, and composition-root plans invoke synchronous in-process key derivation (`KMAC256` under `NIST SP 800-185` Option H1 and classical `BLAKE3` confined strictly to classical `Base` pairing suites), with zero concrete implementations, zero leaked algebraic or vendor types, zero returned concrete or callback handles, and zero `port_substitute` on this in-process cryptographic family.
//! Callers supply constructed `IKdfPort` collaborators inside `KdfCallDeps` as an ordered `BTreeMap` keyed by `KdfIdentifier` from [`crate::declaration`], select the admitted member and `KdfPlanParams` in `KdfCallParams`, pass the per-call `StageIdempotencyKey` from [`boundary_wrappers::idempotency_primitives`] and move-only `KdfInvocationEnvelope` inside `KdfPayload` from [`crate::port`], and receive `KdfOutput` or `KdfError` from [`crate::error`] directly with zero per-function return wrapper.
//! Every invocation executes inside a direct workspace `tracing` span carrying `(run_key, stage_id, member_id)` and emits a structured outcome event recording elapsed duration alongside closed output identifiers and form descriptors on success, or `KdfDisposition`, cause/refusal identifiers, secret-free `KdfRefusalDetail` descriptors, and unconsumed single-use input count on failure, while unselected member identifiers fail closed through the infallible constructor `KdfError::unselected_identifier` returning all unconsumed single-use secret inputs unchanged by move.
//! Behind `#[cfg(any(test, feature = "test-support"))]`, the folder exports owned-object builders, `mock_call_kdf`, multi-sample seeded `proptest` KDF input/context/output form generators, shrinking malformed-encoding and out-of-bound input generators with persisted regression replay, and reusable four-slot `run_kdf_producer_contract` and `run_kdf_consumer_contract` runners verified against `accept_kdf` from [`crate::acceptance`], the owning output receipt decoders across [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], and [`protocol_products::capsule_and_key_forms`], and the context and key product forms across [`protocol_products::deployment_identity`], [`protocol_products::piece_geometry`], [`protocol_products::credential_forms`], and [`protocol_products::capsule_and_key_forms`].
#![cfg_attr(
    test,
    doc = "",
    doc = " Also cross-references [`telemetry_capture::capture`] for `#[cfg(test)]` telemetry assertions via `telemetry-capture` (`[dev-dependencies]`, `features = [\"test-support\"]`)."
)]
//!
//! Requirements:
//! - `CR-05@v2`
//! - `CR-11@v2`
//!
//! Architectural surface and owned types (with zero shared prefix or suffix across every closed enum's variants):
//! - Collaborator-handle aliases, ordered member map, and four-slot family-call signature (`interface.rs` and `mod.rs`):
//!   - `pub type KdfPortHandle = Arc<dyn IKdfPort>;` and `pub type KdfMemberMap = BTreeMap<KdfIdentifier, KdfPortHandle>;` over `IKdfPort` from [`crate::port`] and `KdfIdentifier` from [`crate::declaration`], naming every composed generic in `interface.rs` and forbidding `HashMap`.
//!     - Rationale: post-fold composition roots construct each selected stateless `IKdfPort` concrete once and wire narrow single-member maps into inner-calling concretes alongside stage member maps across concurrent threads, whereas `KdfError` and all secret/single-use boundary wrappers remain uniquely owned with zero `Arc` or `Rc` handles.
//!   - `KdfCallDeps` (`Clone`, `Send + Sync + 'static`, omitting `Default` so production code supplies explicit collaborator maps rather than hidden empty defaults; plain public-field `deps` slot record `pub struct KdfCallDeps { pub members: KdfMemberMap }` with zero private fields and zero inherent class methods), implementing metadata-only `std::fmt::Debug` that formats solely the ordered `KdfIdentifier::name` spellings in `self.members.keys()` without requiring `Debug` on `dyn IKdfPort`.
//!   - `KdfCallParams` (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; plain public-field `params` slot record `pub struct KdfCallParams { pub identifier: KdfIdentifier, pub plan_params: KdfPlanParams }` over [`crate::declaration`] with zero private fields and zero inherent class methods).
//!   - Reuses `KdfPayload` and `KdfOutput` from [`crate::port`] and `KdfError` from [`crate::error`] directly without redeclaring duplicate payload, output, or per-function wrapper structs.
//!   - `pub type KdfCallReturn = Result<KdfOutput, KdfError>;`, `pub type KdfCallFn = fn(&KdfCallDeps, KdfCallParams, KdfPayload) -> KdfCallReturn;`, and the folder's sole exported production function `pub fn call_kdf(deps: &KdfCallDeps, params: KdfCallParams, payload: KdfPayload) -> KdfCallReturn`.
//! - Direct workspace `tracing` instrumentation surface:
//!   - Enters an `info_span!("kdf_port.call", ...)` carrying `run_key` (`64`-character lowercase hexadecimal encoding of `payload.stage_key().correlation_id()` computed via pure nibble-table lookup with zero `as` casts and zero bare integer operators), `stage_id` (`128`-character lowercase hexadecimal encoding of `payload.stage_key().stage_identity_digest()`), `member_id` (`params.identifier.name()`), `scope_kind` (`payload.stage_key().scope_kind().name()`), `operation_mode` (`params.plan_params.operation_mode().name()`), `domain_profile` (`params.plan_params.domain_profile().name()`), and `invocation_kind` (`payload.invocation_kind().name()`).
//!   - Records elapsed `duration_nanos` (`u128`, `#[cfg(not(target_arch = "wasm32"))]` `std::time::Instant::now().elapsed().as_nanos()` and `#[cfg(target_arch = "wasm32")]` `0_u128` so `wasm32` browser targets never panic, observed strictly for write-only telemetry without influencing any branch decision or `KdfCallReturn` because `kdf-port` is a pure in-process family whose `KdfCallDeps` holds zero `clock-port` collaborator).
//!   - Emits a structured outcome event inside that span carrying `duration_nanos`, `output_kind` (`KdfOutputKind::name`), `output_form` (form-descriptor-only `Display` of `KdfOutput`), and `output_bytes` on `Ok(KdfOutput)`, or `duration_nanos`, `disposition` (`KdfDisposition::name`), `cause_kind` (`KdfCauseKind::name`), `refusal_kind` (`Option<&'static str>` via `KdfRefusalKind::name`), `refusal_detail` (secret-free `KdfRefusalDetail` `Display` rendering closed identifiers and form descriptors alone), and `unconsumed_single_use_count` (`KdfUnconsumedInputs::count`) on `Err(KdfError)`.
//!   - In `#[cfg(test)]` unit tests, spans (`"kdf_port.call"` on target `"kdf_port::call"`, level, fields, and enter/exit counts), structured outcome events (target, level, fields, and parent span identity), and zero secret leakage are captured and asserted exclusively via `telemetry_capture::capture::arm` (`telemetry-capture` in `[dev-dependencies]` with `features = ["test-support"]`, bounded `max_records`, targeting `"kdf_port::call"`), with zero local `tracing::Subscriber`, zero `set_global_default`/`set_default`/`with_default`/`rebuild_interest_cache` calls, zero local capture harness, and zero retries, warm-up calls, yields, sleeps, or locks (`CR-05@v2`, `CR-11@v2`).
//! - Behind `#[cfg(any(test, feature = "test-support"))]` (`interface.rs` and `mock.rs`, with zero `port_substitute` and zero adapter or private-field value classes mixed with standalone functions):
//!   - Call-slot builders and standalone function mock:
//!     - `KdfCallDepsOverrides` (`#[derive(Default)]` fieldless overrides struct) and `build_kdf_call_deps(members: KdfMemberMap, overrides: KdfCallDepsOverrides) -> KdfCallDeps` taking `members` as a leading handed parameter ahead of `overrides` so no mock concrete or trivial constant-returning port stub is synthesized inside `kdf-port`.
//!     - `KdfCallParamsOverrides` (`pub identifier: Option<KdfIdentifier>`, `pub plan_params: Option<KdfPlanParams>`) and `build_kdf_call_params(overrides: KdfCallParamsOverrides) -> KdfCallParams`.
//!     - `mock_call_kdf(deps: &KdfCallDeps, params: KdfCallParams, payload: KdfPayload) -> KdfCallReturn` implementing `KdfCallFn` with identical signature and zero extra parameters, returning a valid built `Ok(KdfOutput)` matching `params.plan_params.target_output_form()`.
//!   - Replayable secret-safe sample descriptors, multi-sample seeded `proptest` form builders, and shrinking malformed-input generators:
//!     - `KdfSecretKeySample` (`Clone`, `Debug`, `PartialEq`, `Eq`; `pub form_descriptor: KdfKeyInputFormDescriptor`, `pub parameter_set_digest: Option<ParameterSetDigest>`, `pub key_material: SecretWrapper`), keeping every secret key byte inside zeroize-on-drop `SecretWrapper` from [`boundary_wrappers::secret_wrapper`] (form-descriptor-only `Debug`/`Display` and test-only constant-time `PartialEq`/`Eq`) and cloning `key_material` into independent zeroizing custody on each replay pass to reconstruct valid or out-of-bound `SecretWrapper`, `SingleUseWrapper`, `EncapsulatedKeyProduct`, or `SingleUseEncapsulatedKeyProduct` key slots.
//!     - `KdfPublicSingleUseKeySample` (`Clone`, `PartialEq`, `Eq`, metadata-only `Debug` formatting `material_kind.name()` and `public_bytes.len()` alone; `pub material_kind: PublicSingleUseMaterialKind` from [`boundary_wrappers::single_use_wrapper`], `pub public_bytes: Vec<u8>`) reconstructing non-secret `PublicUnscoped` `SingleUseWrapper` refusal cases without holding secret bytes, and `KdfSeededMalformedKeySample` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; `pub single_use: bool`, `pub accepted_form: EncapsulatedKeyFormDescriptor`, `pub generator_seed: [u8; 32]`, `pub shrink_steps: u32`) deterministically replaying `arb_malformed_encapsulated_key_product` or `arb_malformed_single_use_encapsulated_key_product` from [`protocol_products::capsule_and_key_forms`] without cloning `!Clone` single-use wrappers or accessing private product encodings.
//!     - `KdfContractKeySample` (`Clone`, `Debug`, `PartialEq`, `Eq`; closed enum `SecretMaterial(KdfSecretKeySample)`, `PublicSingleUse(KdfPublicSingleUseKeySample)`, `SeededMalformedEncapsulatedKey(KdfSeededMalformedKeySample)`).
//!     - `KdfContractFreshSample` (`Clone`, `Debug`, `PartialEq`, `Eq`; `pub primary_key: KdfContractKeySample`, `pub secondary_key: Option<KdfContractKeySample>`, `pub derivation_context: KdfContextInput` reusing `KdfContextInput` from [`crate::port`] directly with its metadata-only `Debug`/`Display` and valid or malformed public products across [`protocol_products::deployment_identity`], [`protocol_products::piece_geometry`], [`protocol_products::credential_forms`], and [`protocol_products::capsule_and_key_forms`]) and `KdfContractEnvelopeSample` (`Clone`, `Debug`, `PartialEq`, `Eq`; closed enum `Fresh(Box<KdfContractFreshSample>)`, `ResumeByKey` mirroring `KdfInvocationEnvelope` so `ResumeByKey` regressions replay without dummy key or context fields).
//!     - `KdfContractInvocationSample` (`Clone`, `Debug`, `PartialEq`, `Eq`; `pub plan_params: KdfPlanParams`, `pub stage_key: StageIdempotencyKey`, `pub envelope: KdfContractEnvelopeSample`) and `KdfContractRegressionCase` (`Clone`, `Debug`, `PartialEq`, `Eq`; `pub case_label: String`, `pub sample: KdfContractInvocationSample`), holding zero raw secret bytes outside `SecretWrapper` and replayed in sequence order before new seeded instances are generated on every contract run.
//!     - Named `proptest` strategy and two-arm validation return aliases in `interface.rs`: `KdfKeyInputStrategy = BoxedStrategy<KdfKeyInput>`, `KdfKeyInputStrategyReturn = Result<KdfKeyInputStrategy, KdfDeclarationError>`, `KdfContextInputStrategy = BoxedStrategy<KdfContextInput>`, `KdfContextInputStrategyReturn = Result<KdfContextInputStrategy, KdfDeclarationError>`, `KdfOutputStrategy = BoxedStrategy<KdfOutput>`, `KdfOutputStrategyReturn = Result<KdfOutputStrategy, KdfDeclarationError>`, and `KdfInvocationSampleStrategy = BoxedStrategy<KdfContractInvocationSample>`.
//!     - Per-form and per-declaration `proptest` generator functions: `arb_kdf_key_input_for_form(form: KdfKeyInputFormDescriptor) -> KdfKeyInputStrategyReturn`, `arb_kdf_context_input_for_form(form: KdfContextFormDescriptor, max_transcript_bytes: usize) -> KdfContextInputStrategyReturn`, `arb_kdf_output_for_form(form: KdfOutputFormDescriptor) -> KdfOutputStrategyReturn`, `arb_accepted_kdf_invocation_for_declaration(declaration: KdfMemberDeclaration) -> KdfInvocationSampleStrategy`, and `arb_malformed_kdf_invocation_for_declaration(declaration: KdfMemberDeclaration) -> KdfInvocationSampleStrategy`.
//!   - Closed contract-check identifiers, callee conformance-error carrier, and uniquely owned secret-free runner error (`interface.rs`):
//!     - `KdfProducerContractCheck` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; `AcceptedFormsEmitTargetDescriptor`, `EmittedOutputPassesReceiptConformance`, `CustodyAndSingleUseCommitDiscipline`, `DeterministicRepeatabilityAndDomainSeparation`, exposing `ALL` in strictly ascending `Ord` order and total lowercase snake-case `const fn name(self) -> &'static str`).
//!     - `KdfConsumerContractCheck` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; `AcceptedFormsAndRelatedTuplesSucceed`, `UnacceptedDescriptorAndEnvelopeVariantsRefused`, `ExactBoundaryAcceptanceAndOutsideBoundRefusal`, `MalformedEncodingValueRefusalAndSingleUseRecovery`, exposing `ALL` in strictly ascending `Ord` order and total lowercase snake-case `const fn name(self) -> &'static str`) and `KdfContractCheck` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; `Producer(KdfProducerContractCheck)`, `Consumer(KdfConsumerContractCheck)`, exposing `ALL` in strictly ascending `Ord` order and total `const fn name(self) -> &'static str`).
//!     - `KdfOutputConformanceSource` (`!Clone`, `!Copy`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`, holding zero `Arc` or `Rc` handles and zero raw secret bytes; variants `SecretWrapper(SecretWrapperError)` over [`boundary_wrappers::secret_wrapper`], `SingleUseWrapper(SingleUseWrapperError)` and `SingleUseCommit(Box<SingleUseCommitError>)` over [`boundary_wrappers::single_use_wrapper`], and `CapsuleAndKeyForms(CapsuleAndKeyFormsError)`, `PieceGroupKeyCommit(Box<SingleUsePieceGroupKeyCommitError>)`, and `EncapsulatedKeyCommit(Box<SingleUseEncapsulatedKeyCommitError>)` over [`protocol_products::capsule_and_key_forms`], each carrying the callee's typed error unchanged and surfacing it via `std::error::Error::source`).
//!     - `KdfContractRunnerError` (`!Clone`, `!Copy`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`, holding zero `Arc` or `Rc` handles, zero raw secret bytes, zero closed-set names held as text, zero lossy `String` error details, and zero shared prefix or suffix across variants):
//!       - Wiring, regression-sample, fold, counter, and unexpected-refusal variants: `MissingTargetMemberInDeps { expected_member: KdfIdentifier }`, `DeclarationMemberMismatch { expected_member: KdfIdentifier, declared_member: KdfIdentifier }`, `InvalidRegressionSample { minimized_regression: Box<KdfContractRegressionCase> }`, `AcceptanceFoldMismatch { refusal: KdfCompositionRefusal }` (surfacing `&KdfCompositionRefusal` from [`crate::acceptance`] via `std::error::Error::source`), `SampleCounterOverflow`, and `UnexpectedCallRefusal { check: KdfContractCheck, call_error: Box<KdfError>, minimized_regression: Box<KdfContractRegressionCase> }` (carrying `KdfError` unchanged and surfacing `&KdfError` via `std::error::Error::source`).
//!       - Producer descriptor and receipt-conformance violations: `OutputFormOrWidthMismatch { check: KdfProducerContractCheck, expected_form: KdfOutputFormDescriptor, actual_form: KdfOutputFormDescriptor, expected_bytes: usize, actual_bytes: usize, minimized_regression: Box<KdfContractRegressionCase> }`, `OutputConformanceFailure { check: KdfProducerContractCheck, source: KdfOutputConformanceSource, minimized_regression: Box<KdfContractRegressionCase> }` (surfacing `&KdfOutputConformanceSource` via `std::error::Error::source`), `MemoryOnlyOutputAdmittedToCustody { check: KdfProducerContractCheck, output_form: KdfOutputFormDescriptor, minimized_regression: Box<KdfContractRegressionCase> }`, and `BoundProvenanceInheritanceMismatch { check: KdfProducerContractCheck, inherited_property: KdfInheritedSlotProperty, minimized_regression: Box<KdfContractRegressionCase> }`.
//!       - Producer determinism and domain-separation violations: `NonDeterministicReplayOutput { check: KdfProducerContractCheck, output_form: KdfOutputFormDescriptor, minimized_regression: Box<KdfContractRegressionCase> }` and `UnseparatedCustomizationOutput { check: KdfProducerContractCheck, output_form: KdfOutputFormDescriptor, minimized_regression: Box<KdfContractRegressionCase> }`.
//!       - Consumer violations: `UnacceptedOrMalformedInputSucceeded { check: KdfConsumerContractCheck, unexpected_output_form: KdfOutputFormDescriptor, minimized_regression: Box<KdfContractRegressionCase> }`, `WrongRefusalDisposition { check: KdfConsumerContractCheck, call_error: Box<KdfError>, minimized_regression: Box<KdfContractRegressionCase> }` (carrying `KdfError` unchanged and surfacing `&KdfError` via `std::error::Error::source`), and `SingleUseInputRecoveryMismatch { check: KdfConsumerContractCheck, expected_count: usize, recovered_count: usize, minimized_regression: Box<KdfContractRegressionCase> }`.
//!   - Reusable four-slot producer-contract and consumer-contract test runners and builders (`interface.rs` and `mock.rs`):
//!     - Producer runner records: `KdfProducerContractDeps` (`Clone`; `pub call_deps: KdfCallDeps`), `KdfProducerContractParams` (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; `pub member: KdfIdentifier`, `pub declaration: KdfMemberDeclaration`, `pub proptest_cases_per_profile: u32`, `pub deterministic_seed: [u8; 32]`), `KdfProducerContractPayload` (`Clone`, `Debug`, `PartialEq`, `Eq`; `pub persisted_regressions: Vec<KdfContractRegressionCase>`), and `KdfProducerContractSuccessReturn` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; `pub member: KdfIdentifier`, `pub profiles_verified: usize`, `pub samples_verified: usize`).
//!     - Producer runner entrypoint: `pub type KdfProducerContractReturn = Result<KdfProducerContractSuccessReturn, KdfContractRunnerError>;`, `pub type KdfProducerContractFn = fn(&KdfProducerContractDeps, KdfProducerContractParams, KdfProducerContractPayload) -> KdfProducerContractReturn;`, `pub fn run_kdf_producer_contract(deps: &KdfProducerContractDeps, params: KdfProducerContractParams, payload: KdfProducerContractPayload) -> KdfProducerContractReturn`, and `mock_run_kdf_producer_contract`.
//!     - Consumer runner records: `KdfConsumerContractDeps` (`Clone`; `pub call_deps: KdfCallDeps`), `KdfConsumerContractParams` (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; `pub member: KdfIdentifier`, `pub declaration: KdfMemberDeclaration`, `pub proptest_cases_per_check: u32`, `pub deterministic_seed: [u8; 32]`), `KdfConsumerContractPayload` (`Clone`, `Debug`, `PartialEq`, `Eq`; `pub persisted_regressions: Vec<KdfContractRegressionCase>`), and `KdfConsumerContractSuccessReturn` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; `pub member: KdfIdentifier`, `pub accepted_combinations_verified: usize`, `pub unaccepted_variants_refused: usize`, `pub boundary_cases_verified: usize`, `pub malformed_cases_refused: usize`).
//!     - Consumer runner entrypoint: `pub type KdfConsumerContractReturn = Result<KdfConsumerContractSuccessReturn, KdfContractRunnerError>;`, `pub type KdfConsumerContractFn = fn(&KdfConsumerContractDeps, KdfConsumerContractParams, KdfConsumerContractPayload) -> KdfConsumerContractReturn;`, `pub fn run_kdf_consumer_contract(deps: &KdfConsumerContractDeps, params: KdfConsumerContractParams, payload: KdfConsumerContractPayload) -> KdfConsumerContractReturn`, and `mock_run_kdf_consumer_contract`.
//!     - Sample and regression `*Overrides` and `build_*` builders: `KdfSecretKeySampleOverrides`, `build_kdf_secret_key_sample`, `KdfPublicSingleUseKeySampleOverrides`, `build_kdf_public_single_use_key_sample`, `KdfSeededMalformedKeySampleOverrides`, `build_kdf_seeded_malformed_key_sample`, `KdfContractFreshSampleOverrides`, `build_kdf_contract_fresh_sample`, `KdfContractInvocationSampleOverrides`, `build_kdf_contract_invocation_sample`, `KdfContractRegressionCaseOverrides`, and `build_kdf_contract_regression_case`.
//!     - Runner record `*Overrides` and `build_*` builders: `KdfProducerContractDepsOverrides` and `build_kdf_producer_contract_deps` taking handed `call_deps: KdfCallDeps`, `KdfProducerContractParamsOverrides`, `build_kdf_producer_contract_params`, `KdfProducerContractPayloadOverrides`, `build_kdf_producer_contract_payload`, `KdfProducerContractSuccessReturnOverrides`, `build_kdf_producer_contract_success_return`, `KdfConsumerContractDepsOverrides` and `build_kdf_consumer_contract_deps` taking handed `call_deps: KdfCallDeps`, `KdfConsumerContractParamsOverrides`, `build_kdf_consumer_contract_params`, `KdfConsumerContractPayloadOverrides`, `build_kdf_consumer_contract_payload`, `KdfConsumerContractSuccessReturnOverrides`, and `build_kdf_consumer_contract_success_return`.
//!
//! Branches (`call_kdf`):
//! - `BRANCH-CALL-UNSELECTED-IDENTIFIER-RECOVERING-SINGLE-USE-INPUTS@v2`: Condition: `deps.members.get(&params.identifier)` returns `None` because `params.identifier` is absent from `deps.members`, across either `KdfInvocationEnvelope::Fresh` (carrying `0`, `1`, or `2` single-use key inputs) or `KdfInvocationEnvelope::ResumeByKey`.
//!   Decision: enters the `"kdf_port.call"` `tracing` span carrying `(run_key, stage_id, member_id)` from `payload.stage_key()` and `params.identifier.name()`, refuses dispatch without decoding or committing any input wrapper, captures `stage_key = *payload.stage_key()` and extracts any single-use key wrappers by move via `payload.into_unconsumed_inputs()`, constructs `KdfError` directly via the infallible constructor `KdfError::unselected_identifier(KdfUnselectedIdentifierErrorParams { disposition: KdfPreEffectDisposition::ValueRefusal, identifier: params.identifier, domain_profile: Some(params.plan_params.domain_profile()), stage_key: Some(stage_key), unconsumed_inputs })` (never calling fallible `KdfError::try_new`), and emits a structured failure event in the span carrying `duration_nanos`, `KdfDisposition::ValueRefusal`, `KdfCauseKind::FamilyRefusal`, `KdfRefusalKind::UnselectedIdentifier`, secret-free `KdfRefusalDetail` formatting, and `unconsumed_single_use_count`.
//!   Dependency: `BTreeMap::get`, `StageIdempotencyKey::{scope_kind, correlation_id, stage_identity_digest}` from [`boundary_wrappers::idempotency_primitives`], `KdfIdentifier::name` and `KdfPlanParams::{operation_mode, domain_profile}` from [`crate::declaration`], `KdfPayload::{stage_key, invocation_kind, into_unconsumed_inputs}` from [`crate::port`], `KdfError::unselected_identifier` (`KdfPreEffectDisposition`, `KdfUnselectedIdentifierErrorParams`, `KdfUnconsumedInputs::count`) from [`crate::error`], and direct `tracing` span/event macros.
//!   Outcome: returns `Err(KdfError)` directly (`disposition() == KdfDisposition::ValueRefusal`, `member() == None`, `refusal_detail() == Some(&KdfRefusalDetail::UnselectedIdentifier { identifier: params.identifier })`, and all unconsumed single-use inputs recoverable by move via `KdfError::into_unconsumed_inputs`), with the emitted `"kdf_port.call"` span, structured failure event, and zero secret leakage verified in `#[cfg(test)]` exclusively via `telemetry_capture::capture::arm` over target `"kdf_port::call"`.
//! - `BRANCH-CALL-SELECTED-MEMBER-ERROR-SURFACED-INTACT@v2`: Condition: `deps.members.get(&params.identifier)` yields `Some(port_handle)` and `port_handle.derive(KdfPortParams { plan_params: params.plan_params }, payload)` returns `Err(error)` (either a pre-decode `FamilyRefusal` such as `ReceiptFormRefusal` or `ResumeByKey` protocol refusal, or a post-acceptance member refusal carrying the concrete's `OpaqueMemberSource`).
//!   Decision: enters the `"kdf_port.call"` `tracing` span carrying `(run_key, stage_id, member_id)`, delegates `KdfPortParams { plan_params: params.plan_params }` and `payload` by move to `IKdfPort::derive` through `dyn IKdfPort`, emits a structured failure event in the span recording `duration_nanos`, `error.disposition().name()`, `error.cause_kind().name()`, `error.refusal_kind().map(KdfRefusalKind::name)`, secret-free `error.refusal_detail()` identifier/form-descriptor text, and `error.unconsumed_inputs().count()` without reading raw secret bytes or wrapping/altering `error`, and surfaces `error` unchanged.
//!   Dependency: `BTreeMap::get`, `IKdfPort::derive` and `KdfPortParams` from [`crate::port`], `KdfError::{disposition, cause_kind, refusal_kind, refusal_detail, unconsumed_inputs}` and `KdfRefusalKind::name` from [`crate::error`], `StageIdempotencyKey` from [`boundary_wrappers::idempotency_primitives`], and direct `tracing` span/event macros.
//!   Outcome: returns `Err(error)` intact, preserving `KdfDisposition`, `member`, `KdfErrorCause` (including `downcast_member_source::<E>()` type recovery on `OpaqueMemberSource`), and by-move `KdfUnconsumedInputs` recovery, with the emitted `"kdf_port.call"` span, structured failure event, and zero secret leakage verified in `#[cfg(test)]` exclusively via `telemetry_capture::capture::arm` over target `"kdf_port::call"`.
//! - `BRANCH-CALL-SELECTED-MEMBER-OUTPUT-EMITTED@v2`: Condition: `deps.members.get(&params.identifier)` yields `Some(port_handle)` and `port_handle.derive(KdfPortParams { plan_params: params.plan_params }, payload)` returns `Ok(output)`.
//!   Decision: enters the `"kdf_port.call"` `tracing` span carrying `(run_key, stage_id, member_id)`, delegates `KdfPortParams { plan_params: params.plan_params }` and `payload` by move to `IKdfPort::derive` through `dyn IKdfPort`, emits a structured success event in the span recording `duration_nanos`, `output.kind().name()`, form-descriptor-only `Display` of `output`, and `output.declared_output_byte_length()` without touching or formatting raw secret bytes, and returns `output` directly with zero per-function wrapper.
//!   Dependency: `BTreeMap::get`, `IKdfPort::derive`, `KdfPortParams`, and `KdfOutput::{kind, declared_output_byte_length, fmt}` from [`crate::port`], `KdfOutputKind::name` from [`crate::declaration`], `StageIdempotencyKey` from [`boundary_wrappers::idempotency_primitives`], and direct `tracing` span/event macros.
//!   Outcome: returns `Ok(output)` directly, with the emitted `"kdf_port.call"` span, structured success event, and zero secret leakage verified in `#[cfg(test)]` exclusively via `telemetry_capture::capture::arm` over target `"kdf_port::call"`.
//!
//! Branches (`KdfCallDeps::fmt` for `std::fmt::Debug` and `KdfCallParams` canonical `Ord` ordering):
//! - `BRANCH-CALL-DEPS-METADATA-ONLY-DEBUG-AND-ORDERED-PARAMS`: Condition: `KdfCallDeps` is formatted through `std::fmt::Debug` across empty, single-member, or multi-member `BTreeMap` maps, or `KdfCallParams` values are compared via `PartialOrd` / `Ord` and collected into `BTreeSet`.
//!   Decision: iterates `self.members.keys()` in deterministic ascending `KdfIdentifier` order and formats only `KdfIdentifier::name` spellings without requiring `Debug` on `dyn IKdfPort` or inspecting collaborator internals, while derived `Ord` on `KdfCallParams` orders deterministically by `(identifier, plan_params)` in ascending `wire_code` and field order.
//!   Dependency: `BTreeMap::keys`, `KdfIdentifier::name` and `Ord::cmp` from [`crate::declaration`], and `std::fmt::Formatter::debug_struct`.
//!   Outcome: writes bounded member-key-only `Debug` output (`std::fmt::Result`) and returns deterministic `std::cmp::Ordering` consistent with `BTreeSet` iteration order.
//!
//! Branches (`#[cfg(any(test, feature = "test-support"))]` `arb_kdf_*` generators, `KdfProducerContractCheck`, `KdfConsumerContractCheck`, `KdfContractCheck`, `KdfOutputConformanceSource`, `KdfContractRunnerError`, `run_kdf_producer_contract`, and `run_kdf_consumer_contract`):
//! - `BRANCH-PROPTEST-FORM-AND-ACCEPTED-INVOCATION-GENERATORS`: Condition: `arb_kdf_key_input_for_form`, `arb_kdf_context_input_for_form`, or `arb_kdf_output_for_form` is invoked over a valid or invalid `KdfKeyInputFormDescriptor`, `(KdfContextFormDescriptor, max_transcript_bytes)`, or `KdfOutputFormDescriptor`, or `arb_accepted_kdf_invocation_for_declaration` is invoked over a validated `KdfMemberDeclaration`.
//!   Decision: validates `form.validate()` first and, on `arb_kdf_context_input_for_form`, enforces `min_bytes..=MAX_KDF_CONTEXT_BYTES` (`min_bytes = 1` when `form.requires_non_empty_bytes()`, `0` otherwise, returning `Err(KdfDeclarationError::InvalidDeclarationByteBounds { min_bytes, max_bytes: max_transcript_bytes, ceiling_bytes: MAX_KDF_CONTEXT_BYTES })` without panicking), then composes deterministic boundary-extreme and seeded interior strategies across [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`protocol_products::deployment_identity`], [`protocol_products::piece_geometry`], [`protocol_products::credential_forms`], and [`protocol_products::capsule_and_key_forms`] spanning every accepted mode, profile, width, and cross-slot tuple of `declaration`.
//!   Dependency: `MAX_KDF_CONTEXT_BYTES`, `KdfKeyInputFormDescriptor::validate`, `KdfContextFormDescriptor::{requires_non_empty_bytes, validate}`, and `KdfOutputFormDescriptor::validate` from [`crate::declaration`], wrapper encoders in [`boundary_wrappers::secret_wrapper`] and [`boundary_wrappers::single_use_wrapper`], and `arb_*` form builders across [`protocol_products::deployment_identity`], [`protocol_products::piece_geometry`], and [`protocol_products::capsule_and_key_forms`].
//!   Outcome: returns `Err(KdfDeclarationError)` on invalid form descriptors, `Ok(KdfKeyInputStrategy)` / `Ok(KdfContextInputStrategy)` / `Ok(KdfOutputStrategy)` on valid form descriptors, and `KdfInvocationSampleStrategy` emitting accepted `KdfContractEnvelopeSample::Fresh` samples passing `accept_kdf`.
//! - `BRANCH-PROPTEST-MALFORMED-AND-BOUNDARY-INVOCATION-GENERATORS`: Condition: `arb_malformed_kdf_invocation_for_declaration` is invoked over a validated `KdfMemberDeclaration`.
//!   Decision: composes secret-safe `KdfContractInvocationSample` strategies covering `KdfContractEnvelopeSample::ResumeByKey`, unaccepted modes/profiles/descriptors/relations, `PublicSingleUse` and `DecryptedCredential` key slots, outside-bound key/context widths (`min_* - 1` via `checked_sub` and `max_* + 1` via `checked_add`), and shrinking malformed product encodings (`arb_malformed_deployment_id`, `arb_malformed_parameter_set_digest`, `arb_malformed_group_index_product`, `arb_malformed_capsule_product`, `arb_malformed_encapsulated_key_product`, `arb_malformed_single_use_encapsulated_key_product`).
//!   Dependency: `KdfMemberDeclaration` accessors from [`crate::declaration`], `SecretWrapper::try_new` from [`boundary_wrappers::secret_wrapper`], and `arb_malformed_*` generators across [`protocol_products::deployment_identity`], [`protocol_products::piece_geometry`], and [`protocol_products::capsule_and_key_forms`].
//!   Outcome: returns `KdfInvocationSampleStrategy` emitting secret-safe `KdfContractInvocationSample` instances that every conforming `IKdfPort` member refuses with `KdfDisposition::ValueRefusal`.
//! - `BRANCH-CONTRACT-CHECK-IDENTIFIERS-AND-ERROR-DISPLAY`: Condition: `KdfProducerContractCheck::ALL`, `KdfConsumerContractCheck::ALL`, and `KdfContractCheck::ALL` are queried via `name(self)` or compared across `BTreeSet`, `KdfPublicSingleUseKeySample` is formatted via `std::fmt::Debug`, or any `KdfOutputConformanceSource` or `KdfContractRunnerError` variant is formatted via `std::fmt::Display` and queried via `std::error::Error::source`.
//!   Decision: exhaustive `match` maps every closed check variant to its distinct canonical snake-case `&'static str` spelling in strictly ascending `Ord` order, formats metadata-only `Debug` on `KdfPublicSingleUseKeySample` and secret-free `Display` diagnostics on `KdfOutputConformanceSource` and `KdfContractRunnerError` strictly from closed identifier `name()` spellings, form descriptors, byte lengths, and non-secret regression labels, and surfaces the intact callee error reference from `Error::source` on `KdfOutputConformanceSource`, `AcceptanceFoldMismatch`, `UnexpectedCallRefusal`, `OutputConformanceFailure`, and `WrongRefusalDisposition` (`None` on direct runner violations).
//!   Dependency: closed-set `<Identifier>::name` across [`crate::declaration`], [`crate::error`], and [`boundary_wrappers::single_use_wrapper`], `KdfError::fmt` from [`crate::error`], `KdfCompositionRefusal::fmt` from [`crate::acceptance`], callee error `fmt` across [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], and [`protocol_products::capsule_and_key_forms`], and `std::fmt::Formatter`.
//!   Outcome: returns distinct static spellings, canonical ascending `ALL` / `BTreeSet` ordering, secret-free `Debug` and `Display` output (`std::fmt::Result`), and intact `Error::source` traversal.
//! - `BRANCH-PRODUCER-CONTRACT-MISSING-MEMBER-OR-ACCEPTANCE-MISMATCH`: Condition: `run_kdf_producer_contract` is invoked when `!deps.call_deps.members.contains_key(&params.member)`, when `params.declaration.member() != params.member`, when a persisted regression case in `payload.persisted_regressions` carries `KdfContractEnvelopeSample::ResumeByKey`, `KdfContractKeySample::SeededMalformedEncapsulatedKey`, or an unconstructible key wrapper, when a `Fresh` sample fails `accept_kdf`, or when checked sample counting (`usize::checked_add`) overflows.
//!   Decision: fails closed before output-conformance counting by checking member presence in `deps.call_deps.members`, verifying `params.declaration.member() == params.member`, rejecting non-`Fresh`, malformed-key, or unconstructible persisted regression samples as `InvalidRegressionSample`, checking every `Fresh` sample's `(params.declaration, sample.plan_params, slot_forms)` against `accept_kdf(&KdfAcceptanceDeps, ...)`, and incrementing `profiles_verified` and `samples_verified` via `usize::checked_add`.
//!   Dependency: `BTreeMap::contains_key`, `KdfMemberDeclaration::member` from [`crate::declaration`], `accept_kdf` (`KdfAcceptanceDeps`, `KdfAcceptanceParams`, `KdfAcceptancePayload`) from [`crate::acceptance`], and `usize::checked_add`.
//!   Outcome: returns `Err(KdfContractRunnerError::MissingTargetMemberInDeps { expected_member: params.member })`, `Err(KdfContractRunnerError::DeclarationMemberMismatch { expected_member: params.member, declared_member: params.declaration.member() })`, `Err(KdfContractRunnerError::InvalidRegressionSample { minimized_regression })`, `Err(KdfContractRunnerError::AcceptanceFoldMismatch { refusal })`, or `Err(KdfContractRunnerError::SampleCounterOverflow)`.
//! - `BRANCH-PRODUCER-CONTRACT-CONFORMANCE-AND-DETERMINISM-VERIFIED`: Condition: `deps.call_deps.members` holds `params.member` matching `params.declaration.member()`, checked counters succeed, and every persisted regression in `payload.persisted_regressions` (replayed ahead of seeded generation) plus every seeded multi-sample instance generated across `params.declaration.accepted_domain_profiles()` emits `Ok(output)` passing descriptor, receipt-decoder, custody-class, single-use commit, deterministic repeatability, and domain-customization separation checks.
//!   Decision: replays `payload.persisted_regressions` ahead of seeded `proptest` samples across every accepted input form, byte-bound extreme, interior width, and related cross-slot tuple, computing `KdfAcceptedForms` via `accept_kdf`, invoking `call_kdf`, and verifying `output.form_descriptor() == accepted.output_form` and `output.declared_output_byte_length() == accepted.output_width.byte_length()`.
//!   Validates `output` through its owning wrapper or product receipt decoder (`SecretWrapper`, `SingleUseWrapper::inspect_for_receipt` and `commit(OutputEmission)`, `PieceGroupKeyProduct::decode_receipt`, `SingleUsePieceGroupKeyProduct::decode_receipt` and `commit(OutputEmission)`, `EncapsulatedKeyProduct::decode_receipt`, or `SingleUseEncapsulatedKeyProduct::decode_receipt` and `commit(OutputEmission)`), custody persistence gating (`expose_for_custody`), bound geometric/digest provenance inheritance, constant-time equality across identical fresh replays, and output distinctness under distinct domain customizations.
//!   Dependency: `call_kdf`, `accept_kdf` from [`crate::acceptance`], `SecretWrapper::{expose_secret_bytes, expose_for_custody}` from [`boundary_wrappers::secret_wrapper`], `SingleUseWrapper::{inspect_for_receipt, expose_for_custody, commit}` from [`boundary_wrappers::single_use_wrapper`], and `{PieceGroupKeyProduct, SingleUsePieceGroupKeyProduct, EncapsulatedKeyProduct, SingleUseEncapsulatedKeyProduct}::{decode_receipt, expose_for_custody}` plus single-use `commit` from [`protocol_products::capsule_and_key_forms`].
//!   Outcome: returns `Ok(KdfProducerContractSuccessReturn { member: params.member, profiles_verified, samples_verified })`.
//! - `BRANCH-PRODUCER-CONTRACT-VIOLATION-REPORTED-WITH-REGRESSION`: Condition: during `run_kdf_producer_contract` replay or seeded `proptest` shrinking, `call_kdf` returns `Err(error)` on an accepted valid sample, emits a `KdfOutput` whose form descriptor or width disagrees with `KdfAcceptedForms`, fails an owning wrapper or product receipt-decoder / custody / single-use commit check, admits a `MemoryOnly` output to persistent custody, violates bound provenance inheritance, or violates deterministic repeatability or domain separation.
//!   Decision: shrinks any seeded `proptest` failure to a minimal secret-safe `KdfContractInvocationSample`, packages it into `KdfContractRegressionCase`, and carries any callee `KdfError` or `KdfOutputConformanceSource` unchanged alongside the typed `KdfContractCheck` / `KdfProducerContractCheck` classification without exposing raw secret bytes.
//!   Dependency: `call_kdf`, `accept_kdf` from [`crate::acceptance`], and `proptest::test_runner::TestRunner`.
//!   Outcome: returns `Err(KdfContractRunnerError)` (`UnexpectedCallRefusal`, `OutputFormOrWidthMismatch`, `OutputConformanceFailure`, `MemoryOnlyOutputAdmittedToCustody`, `BoundProvenanceInheritanceMismatch`, `NonDeterministicReplayOutput`, or `UnseparatedCustomizationOutput`) carrying `Box<KdfContractRegressionCase>`.
//! - `BRANCH-CONSUMER-CONTRACT-ACCEPTED-BOUNDED-AND-MALFORMED-REFUSALS-VERIFIED`: Condition: `deps.call_deps.members` holds `params.member` matching `params.declaration.member()`, checked counters succeed, and `call_kdf` satisfies all four consumer-contract checks over `payload.persisted_regressions` (replayed ahead of seeded cases) and seeded `proptest` instances across [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`protocol_products::deployment_identity`], [`protocol_products::piece_geometry`], [`protocol_products::credential_forms`], and [`protocol_products::capsule_and_key_forms`].
//!   Decision: proves accepted forms and related multi-input tuples succeed, refuses every unaccepted closed descriptor, mode, profile, relation, secondary-key presence, decrypted-credential, and `ResumeByKey` variant with `KdfDisposition::ValueRefusal`, and proves acceptance holds at each declared key, customization, context, and output byte bound (`min_*` and `max_*`) while refusal holds just outside each declared bound (`min_* - 1` via `checked_sub` and `max_* + 1` via `checked_add` where representable at the `KdfPayload` boundary) with `KdfDisposition::ValueRefusal`.
//!   Proves malformed product encodings wrapped under accepted form descriptors (`arb_malformed_deployment_id`, `arb_malformed_parameter_set_digest`, `arb_malformed_group_index_product`, `arb_malformed_capsule_product`, `arb_malformed_encapsulated_key_product`, `arb_malformed_single_use_encapsulated_key_product`) fail with `KdfDisposition::ValueRefusal`, and verifies via constant-time `KdfUnconsumedInputs` equality against freshly reconstructed reference inputs that every refusal returns all unconsumed single-use `primary_key` and `secondary_key` wrappers unchanged by move.
//!   Dependency: `call_kdf`, `accept_kdf` from [`crate::acceptance`], `KdfError::{disposition, into_unconsumed_inputs}` and `KdfUnconsumedInputs` constant-time equality from [`crate::error`], `usize::{checked_add, checked_sub}`, and `arb_malformed_*` generators across [`protocol_products::deployment_identity`], [`protocol_products::piece_geometry`], and [`protocol_products::capsule_and_key_forms`].
//!   Outcome: returns `Ok(KdfConsumerContractSuccessReturn { member: params.member, accepted_combinations_verified, unaccepted_variants_refused, boundary_cases_verified, malformed_cases_refused })`.
//! - `BRANCH-CONSUMER-CONTRACT-MISSING-MEMBER-OR-VIOLATION-REPORTED`: Condition: `run_kdf_consumer_contract` is invoked when `params.member` is absent from `deps.call_deps.members` or disagrees with `params.declaration.member()`, when a persisted regression case in `payload.persisted_regressions` cannot construct a `KdfPayload`, when checked sample counting (`usize::checked_add`) overflows, or when `call_kdf` refuses an accepted boundary/tuple sample, accepts an unaccepted/out-of-bound/malformed sample, returns a disposition other than `KdfDisposition::ValueRefusal`, or drops/mutates an unconsumed single-use key input on refusal.
//!   Decision: fails closed on missing or mismatched member wiring, invalid persisted regression fixtures, fold mismatches, or counter overflow (`MissingTargetMemberInDeps`, `DeclarationMemberMismatch`, `InvalidRegressionSample`, `AcceptanceFoldMismatch`, or `SampleCounterOverflow`), or shrinks any seeded `proptest` failure to a minimal secret-safe `KdfContractRegressionCase` and returns the matching `KdfContractCheck` / `KdfConsumerContractCheck` failure variant carrying any callee `KdfError` unchanged without exposing raw secret bytes.
//!   Dependency: `BTreeMap::contains_key`, `KdfMemberDeclaration::member` from [`crate::declaration`], `call_kdf`, `KdfError::{disposition, into_unconsumed_inputs}` from [`crate::error`], `usize::checked_add`, and `proptest::test_runner::TestRunner`.
//!   Outcome: returns `Err(KdfContractRunnerError)` (`MissingTargetMemberInDeps`, `DeclarationMemberMismatch`, `InvalidRegressionSample`, `AcceptanceFoldMismatch`, `SampleCounterOverflow`, `UnexpectedCallRefusal`, `UnacceptedOrMalformedInputSucceeded`, `WrongRefusalDisposition`, or `SingleUseInputRecoveryMismatch`).

use std::fmt::{Debug, Formatter};

use crate::declaration::KdfIdentifier;
use crate::error::{
    KdfError, KdfPreEffectDisposition, KdfRefusalKind, KdfUnselectedIdentifierErrorParams,
};
use crate::port::{KdfPayload, KdfPortParams};

mod interface;
#[cfg(any(test, feature = "test-support"))]
mod interface_contract;
#[cfg(any(test, feature = "test-support"))]
mod mock;
#[cfg(any(test, feature = "test-support"))]
mod mock_consumer_contract;
#[cfg(any(test, feature = "test-support"))]
mod mock_malformed;
#[cfg(any(test, feature = "test-support"))]
mod mock_malformed_products;
#[cfg(any(test, feature = "test-support"))]
mod mock_producer_contract;
#[cfg(any(test, feature = "test-support"))]
mod mock_producer_output;
#[cfg(any(test, feature = "test-support"))]
mod mock_proptest;
#[cfg(any(test, feature = "test-support"))]
mod mock_proptest_profiles;
#[cfg(any(test, feature = "test-support"))]
mod mock_samples;

pub use interface::{
    KdfCallDeps, KdfCallFn, KdfCallParams, KdfCallReturn, KdfMemberMap, KdfPortHandle,
};
#[cfg(any(test, feature = "test-support"))]
pub use interface::{
    KdfConsumerContractCheck, KdfConsumerContractDeps, KdfConsumerContractFn,
    KdfConsumerContractParams, KdfConsumerContractPayload, KdfConsumerContractReturn,
    KdfConsumerContractSuccessReturn, KdfContextInputStrategy, KdfContextInputStrategyReturn,
    KdfContractCheck, KdfContractEnvelopeSample, KdfContractFreshSample,
    KdfContractInvocationSample, KdfContractKeySample, KdfContractRegressionCase,
    KdfContractRunnerError, KdfInvocationSampleStrategy, KdfKeyInputStrategy,
    KdfKeyInputStrategyReturn, KdfOutputConformanceSource, KdfOutputStrategy,
    KdfOutputStrategyReturn, KdfProducerContractCheck, KdfProducerContractDeps,
    KdfProducerContractFn, KdfProducerContractParams, KdfProducerContractPayload,
    KdfProducerContractReturn, KdfProducerContractSuccessReturn, KdfPublicSingleUseKeySample,
    KdfSecretKeySample, KdfSeededMalformedKeySample,
};
#[cfg(any(test, feature = "test-support"))]
pub use mock::{
    KdfCallDepsOverrides, KdfCallParamsOverrides, KdfConsumerContractDepsOverrides,
    KdfConsumerContractParamsOverrides, KdfConsumerContractPayloadOverrides,
    KdfConsumerContractSuccessReturnOverrides, KdfContractFreshSampleOverrides,
    KdfContractInvocationSampleOverrides, KdfContractRegressionCaseOverrides,
    KdfProducerContractDepsOverrides, KdfProducerContractParamsOverrides,
    KdfProducerContractPayloadOverrides, KdfProducerContractSuccessReturnOverrides,
    KdfPublicSingleUseKeySampleOverrides, KdfSecretKeySampleOverrides,
    KdfSeededMalformedKeySampleOverrides, build_kdf_call_deps, build_kdf_call_params,
    build_kdf_consumer_contract_deps, build_kdf_consumer_contract_params,
    build_kdf_consumer_contract_payload, build_kdf_consumer_contract_success_return,
    build_kdf_contract_fresh_sample, build_kdf_contract_invocation_sample,
    build_kdf_contract_regression_case, build_kdf_producer_contract_deps,
    build_kdf_producer_contract_params, build_kdf_producer_contract_payload,
    build_kdf_producer_contract_success_return, build_kdf_public_single_use_key_sample,
    build_kdf_secret_key_sample, build_kdf_seeded_malformed_key_sample, mock_call_kdf,
    mock_run_kdf_consumer_contract, mock_run_kdf_producer_contract,
};
#[cfg(any(test, feature = "test-support"))]
pub use mock_consumer_contract::run_kdf_consumer_contract;
#[cfg(any(test, feature = "test-support"))]
pub use mock_malformed_products::arb_malformed_kdf_invocation_for_declaration;
#[cfg(any(test, feature = "test-support"))]
pub use mock_producer_contract::run_kdf_producer_contract;
#[cfg(any(test, feature = "test-support"))]
pub use mock_proptest::{
    arb_accepted_kdf_invocation_for_declaration, arb_kdf_context_input_for_form,
    arb_kdf_key_input_for_form, arb_kdf_output_for_form,
};

const LOWER_HEX_CHARS: [char; 16] = [
    '0', '1', '2', '3', '4', '5', '6', '7', '8', '9', 'a', 'b', 'c', 'd', 'e', 'f',
];

fn encode_lower_hex(bytes: &[u8]) -> String {
    let mut encoded = String::with_capacity(bytes.len().saturating_mul(2_usize));
    for &byte in bytes {
        let high_nibble = byte.checked_shr(4_u32).unwrap_or(0_u8);
        let low_nibble = byte & 0x0F_u8;
        encoded.push(
            LOWER_HEX_CHARS
                .get(usize::from(high_nibble))
                .copied()
                .unwrap_or('0'),
        );
        encoded.push(
            LOWER_HEX_CHARS
                .get(usize::from(low_nibble))
                .copied()
                .unwrap_or('0'),
        );
    }
    encoded
}

impl Debug for KdfCallDeps {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        let member_names: Vec<&'static str> = self
            .members
            .keys()
            .copied()
            .map(KdfIdentifier::name)
            .collect();
        f.debug_struct("KdfCallDeps")
            .field("members", &member_names)
            .finish()
    }
}

fn emit_failure_event(duration_nanos: u128, error: &KdfError) {
    let refusal_detail_text = error.refusal_detail().map(ToString::to_string);
    tracing::warn!(
        duration_nanos,
        disposition = error.disposition().name(),
        cause_kind = error.cause_kind().name(),
        refusal_kind = error.refusal_kind().map(KdfRefusalKind::name),
        refusal_detail = refusal_detail_text.as_deref(),
        unconsumed_single_use_count = error.unconsumed_inputs().count(),
        "kdf_port.call failed"
    );
}

fn execute_call_kdf(
    deps: &KdfCallDeps,
    params: KdfCallParams,
    payload: KdfPayload,
) -> KdfCallReturn {
    let Some(port_handle) = deps.members.get(&params.identifier) else {
        let stage_key = *payload.stage_key();
        let domain_profile = params.plan_params.domain_profile();
        let unconsumed_inputs = payload.into_unconsumed_inputs();
        return Err(KdfError::unselected_identifier(
            KdfUnselectedIdentifierErrorParams {
                disposition: KdfPreEffectDisposition::ValueRefusal,
                identifier: params.identifier,
                domain_profile: Some(domain_profile),
                stage_key: Some(stage_key),
                unconsumed_inputs,
            },
        ));
    };

    port_handle.derive(
        KdfPortParams {
            plan_params: params.plan_params,
        },
        payload,
    )
}

/// Single `kdf-port` family call entrypoint dispatching synchronous key derivation or dual-PRF combining through `deps.members` inside a `"kdf_port.call"` `tracing` span (`CR-05`, `CR-11`).
///
/// # Examples
///
/// ```
/// // Covers: CR-05, CR-11, BRANCH-CALL-UNSELECTED-IDENTIFIER-RECOVERING-SINGLE-USE-INPUTS, BRANCH-CALL-SELECTED-MEMBER-OUTPUT-EMITTED, BRANCH-CALL-DEPS-METADATA-ONLY-DEBUG-AND-ORDERED-PARAMS
/// // Contract: call_kdf formats metadata-only KdfCallDeps Debug, emits derived KdfOutput directly for selected members, and fails closed via KdfError::unselected_identifier recovering unconsumed single-use inputs by move when an identifier is absent from deps.members.
/// // Arrange: an IKdfPort implementer registered solely under Kmac256 in KdfCallDeps, a 32-byte PlaintextRootVerificationKey plan, an accepted Fresh payload for Kmac256, and an unselected Blake3Keyed Fresh payload carrying a single-use primary key.
/// // Act: inspect KdfCallDeps Debug, invoke call_kdf for selected Kmac256, and invoke call_kdf for unselected Blake3Keyed.
/// // Assert: Debug lists ["kmac256"] alone, selected Kmac256 returns Ok(KdfOutput) matching the target form, and unselected Blake3Keyed matches whole expected KdfError::unselected_identifier and recovers its single-use primary key via into_unconsumed_inputs.
/// use std::collections::BTreeMap;
/// use std::sync::Arc;
/// use boundary_wrappers::idempotency_primitives::{
///     IdempotencyScopeKind, StageIdempotencyKey, StageIdempotencyKeyConstructorParams,
/// };
/// use boundary_wrappers::secret_wrapper::{
///     SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParams,
/// };
/// use boundary_wrappers::single_use_wrapper::{
///     SingleUseFormDescriptor, SingleUseMaterial, SingleUseWrapper,
///     SingleUseWrapperConstructorParams,
/// };
/// use kdf_port::call::{KdfCallDeps, KdfCallParams, KdfMemberMap, call_kdf};
/// use kdf_port::declaration::{
///     KdfCustomizationPolicy, KdfDomainProfile, KdfIdentifier, KdfKeyInputFormDescriptor,
///     KdfOperationMode, KdfOutputFormDescriptor, KdfOutputWidthDescriptor, KdfPlanParams,
///     KdfPlanParamsConstructorParams,
/// };
/// use kdf_port::error::{
///     KdfError, KdfPreEffectDisposition, KdfUnconsumedInputs, KdfUnconsumedKeyInput,
///     KdfUnselectedIdentifierErrorParams,
/// };
/// use kdf_port::port::{
///     BoundedPublicTranscriptContext, IKdfPort, KdfContextInput, KdfInput,
///     KdfInvocationEnvelope, KdfKeyInput, KdfOutput, KdfPayload, KdfPortParams, KdfPortReturn,
/// };
///
/// struct DoctestKmacPort;
///
/// impl IKdfPort for DoctestKmacPort {
///     fn derive(&self, params: KdfPortParams, _payload: KdfPayload) -> KdfPortReturn {
///         let derived = SecretWrapper::try_new(SecretWrapperConstructorParams {
///             form_descriptor: SecretFormDescriptor::DerivedKeyMaterial {
///                 declared_byte_length: params.output_width().byte_length(),
///             },
///             secret_bytes: vec![0xA5_u8; params.output_width().byte_length()],
///         })
///         .expect("32-byte derived output satisfies SecretWrapper bounds");
///         Ok(KdfOutput::MultiUseSecret(derived))
///     }
/// }
///
/// // Arrange
/// let mut members: KdfMemberMap = BTreeMap::new();
/// members.insert(KdfIdentifier::Kmac256, Arc::new(DoctestKmacPort));
/// let deps = KdfCallDeps { members };
/// let target_output_form = KdfOutputFormDescriptor::MultiUseSecret {
///     secret_form: SecretFormDescriptor::DerivedKeyMaterial {
///         declared_byte_length: 32,
///     },
/// };
/// let plan_params = KdfPlanParams::try_new(KdfPlanParamsConstructorParams {
///     operation_mode: KdfOperationMode::DomainSeparatedDerivation,
///     domain_profile: KdfDomainProfile::PlaintextRootVerificationKey,
///     customization_policy: KdfCustomizationPolicy::ProtocolDefault,
///     output_width: KdfOutputWidthDescriptor::Bits256,
///     target_output_form,
/// })?;
/// let stage_key = StageIdempotencyKey::try_new(StageIdempotencyKeyConstructorParams {
///     scope_kind: IdempotencyScopeKind::StageExecution,
///     correlation_id: [0x11_u8; 32],
///     stage_identity_digest: [0x22_u8; 64],
///     issued_at_unix_millis: 1_700_000_000_000,
/// })?;
/// let multi_key = SecretWrapper::try_new(SecretWrapperConstructorParams {
///     form_descriptor: SecretFormDescriptor::HolderSeed {
///         declared_byte_length: 32,
///     },
///     secret_bytes: vec![0x33_u8; 32],
/// })?;
/// let single_inner = SecretWrapper::try_new(SecretWrapperConstructorParams {
///     form_descriptor: SecretFormDescriptor::WrappingKey {
///         declared_byte_length: 32,
///     },
///     secret_bytes: vec![0x44_u8; 32],
/// })?;
/// let expected_single_inner = single_inner.clone();
/// let single_use_form = SingleUseFormDescriptor::AssetScoped {
///     secret_form: single_inner.form_descriptor(),
/// };
/// let single_use = SingleUseWrapper::try_new(SingleUseWrapperConstructorParams {
///     form_descriptor: single_use_form,
///     material: SingleUseMaterial::Secret(single_inner),
/// })?;
/// let expected_single_use = SingleUseWrapper::try_new(SingleUseWrapperConstructorParams {
///     form_descriptor: single_use_form,
///     material: SingleUseMaterial::Secret(expected_single_inner),
/// })?;
/// let expected_unselected_err = KdfError::unselected_identifier(
///     KdfUnselectedIdentifierErrorParams {
///         disposition: KdfPreEffectDisposition::ValueRefusal,
///         identifier: KdfIdentifier::Blake3Keyed,
///         domain_profile: Some(KdfDomainProfile::PlaintextRootVerificationKey),
///         stage_key: Some(stage_key),
///         unconsumed_inputs: KdfUnconsumedInputs {
///             primary_key: Some(KdfUnconsumedKeyInput::SecretMaterial(expected_single_use)),
///             secondary_key: None,
///         },
///     },
/// );
///
/// // Act
/// let deps_debug = format!("{deps:?}");
/// let derived = call_kdf(
///     &deps,
///     KdfCallParams {
///         identifier: KdfIdentifier::Kmac256,
///         plan_params: plan_params.clone(),
///     },
///     KdfPayload {
///         stage_key,
///         envelope: KdfInvocationEnvelope::Fresh(Box::new(KdfInput {
///             primary_key: KdfKeyInput::MultiUseSecret(multi_key),
///             secondary_key: None,
///             derivation_context: KdfContextInput::BoundedPublicTranscript(
///                 BoundedPublicTranscriptContext {
///                     transcript_bytes: b"ctx".to_vec(),
///                 },
///             ),
///         })),
///     },
/// )?;
/// let unselected_err = call_kdf(
///     &deps,
///     KdfCallParams {
///         identifier: KdfIdentifier::Blake3Keyed,
///         plan_params,
///     },
///     KdfPayload {
///         stage_key,
///         envelope: KdfInvocationEnvelope::Fresh(Box::new(KdfInput {
///             primary_key: KdfKeyInput::SingleUseSecret(single_use),
///             secondary_key: None,
///             derivation_context: KdfContextInput::BoundedPublicTranscript(
///                 BoundedPublicTranscriptContext {
///                     transcript_bytes: b"ctx".to_vec(),
///                 },
///             ),
///         })),
///     },
/// )
/// .expect_err("unselected Blake3Keyed must fail closed");
///
/// // Assert
/// assert_eq!(deps_debug, "KdfCallDeps { members: [\"kmac256\"] }");
/// assert_eq!(derived.form_descriptor(), target_output_form);
/// assert_eq!(unselected_err, expected_unselected_err);
/// let recovered = unselected_err.into_unconsumed_inputs();
/// assert_eq!(recovered.count(), 1_usize);
/// assert_eq!(
///     recovered.primary_key_form(),
///     Some(KdfKeyInputFormDescriptor::SingleUseSecret { single_use_form })
/// );
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub fn call_kdf(deps: &KdfCallDeps, params: KdfCallParams, payload: KdfPayload) -> KdfCallReturn {
    let run_key = encode_lower_hex(payload.stage_key().correlation_id());
    let stage_id = encode_lower_hex(payload.stage_key().stage_identity_digest());
    let span = tracing::info_span!(
        "kdf_port.call",
        run_key = run_key.as_str(),
        stage_id = stage_id.as_str(),
        member_id = params.identifier.name(),
        scope_kind = payload.stage_key().scope_kind().name(),
        operation_mode = params.plan_params.operation_mode().name(),
        domain_profile = params.plan_params.domain_profile().name(),
        invocation_kind = payload.invocation_kind().name(),
    );
    let _span_guard = span.enter();
    #[cfg(not(target_arch = "wasm32"))]
    let started_at = std::time::Instant::now();

    let outcome = execute_call_kdf(deps, params, payload);

    #[cfg(not(target_arch = "wasm32"))]
    let duration_nanos: u128 = started_at.elapsed().as_nanos();
    #[cfg(target_arch = "wasm32")]
    let duration_nanos: u128 = 0_u128;

    match outcome {
        Ok(output) => {
            tracing::info!(
                duration_nanos,
                output_kind = output.kind().name(),
                output_form = %output,
                output_bytes = output.declared_output_byte_length(),
                "kdf_port.call succeeded"
            );
            Ok(output)
        }
        Err(error) => {
            emit_failure_event(duration_nanos, &error);
            Err(error)
        }
    }
}

#[cfg(test)]
mod test;
#[cfg(test)]
mod test_call_dispatch;
#[cfg(test)]
mod test_consumer_contract;
#[cfg(test)]
mod test_consumer_faults;
#[cfg(test)]
mod test_generators;
#[cfg(test)]
mod test_producer_contract;
#[cfg(test)]
mod test_producer_faults;
#[cfg(test)]
mod test_runner_diagnostics;
#[cfg(test)]
mod test_unselected_and_telemetry;
