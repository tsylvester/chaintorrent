//! Deterministic seeded and fault-injectable stateful operating-system entropy port substitute and reusable port-contract test runner over [`crate::declaration`], [`crate::error`], [`crate::port`], [`crate::acceptance`], [`crate::call`], [`boundary_wrappers::secret_wrapper`], and [`boundary_wrappers::idempotency_primitives`].
//!
//! This `#[cfg(any(test, feature = "test-support"))]` folder of `entropy-port` depends exclusively on [`crate::declaration`], [`crate::error`], [`crate::port`], [`crate::acceptance`], [`crate::call`], [`boundary_wrappers::secret_wrapper`], and [`boundary_wrappers::idempotency_primitives`] and owns the in-memory stateful `IEntropyPort` substitute and the reusable `entropy-port` port-contract test runner (exposing zero concrete or vendor types and adding zero mock variants to `EntropyIdentifier` in [`crate::declaration`]):
//! - Substitute stream and history constants `DEFAULT_ENTROPY_SUBSTITUTE_SEED: u64 = 0x5EED_E770_C0DE_0001_u64` (consumed exclusively by `mock.rs` builders so `EntropyPortSubstitute::try_new` requires an explicit initial state without hidden defaults), `ENTROPY_SUBSTITUTE_STREAM_KEY_PREFIX: &[u8; 24] = b"chaintorrent.ep.sub.key."` (concatenated with `seed.to_le_bytes()` into a `32`-byte `KMAC256` key within `1..=MAX_DIGEST_KEY_BYTE_LENGTH`), `ENTROPY_SUBSTITUTE_STREAM_CUSTOMIZATION: &[u8; 40] = b"chaintorrent.entropy_port.substitute.v1."` (within `1..=MAX_DIGEST_CUSTOMIZATION_BYTE_LENGTH`), and `MAX_ENTROPY_SUBSTITUTE_RECORDED_CALLS: usize = 4096` (bounding in-memory call-observation retention fail-closed).
//! - Closed outer-edge fault identifier `EntropySubstituteFaultKind` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, `Display`) enumerating `OsSourceUnavailable`, `PreDrawDeadlineElapsed`, and `KernelReadInterrupted`, with total canonical snake-case spelling `EntropySubstituteFaultKind::name` (`"os_source_unavailable"`, `"pre_draw_deadline_elapsed"`, `"kernel_read_interrupted"`).
//! - Explicit initial service state `EntropySubstituteInitialState` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`) enumerating `SeededHealthy { seed: u64 }`, dedicated outer-edge refusal states `AlwaysUnavailable`, `DeadlineAlwaysElapsed`, and `ReadAlwaysInterrupted` (providing one dedicated initial state per outer-edge `EntropyDisposition::PreEffectFailure` that no request payload can reach), `FailAfterHealthyDraws { seed: u64, healthy_draw_budget: usize, fault: EntropySubstituteFaultKind }`, and `TransientFaultsThenHealthy { seed: u64, remaining_fault_count: usize, fault: EntropySubstituteFaultKind }`.
//! - Runtime fault-injection directive `EntropySubstituteFaultDirective` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`) enumerating `RestoreHealthy`, `FailNextDraws { count: usize, fault: EntropySubstituteFaultKind }`, `LatchPersistentFault { fault: EntropySubstituteFaultKind }`, and `FailAfterRemainingHealthyDraws { healthy_draw_budget: usize, fault: EntropySubstituteFaultKind }`, paired with observable schedule descriptor `EntropySubstituteActiveMode` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`) enumerating `Healthy`, `PersistentFault { fault: EntropySubstituteFaultKind }`, `TransientFaultCountdown { remaining_fault_count: usize, fault: EntropySubstituteFaultKind }`, and `HealthyDrawBudgetCountdown { remaining_healthy_draws: usize, fault: EntropySubstituteFaultKind }`.
//! - Secret-free call-history records storing zero raw secret bytes (so `SecretWrapper` zeroization when callers drop `EntropyOutput` leaves zero residual secret material in substitute state):
//!   - `EntropySubstituteRecordedOutcome` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`) enumerating `EmittedDraw { draw_sequence: u64, output_form: EntropyDrawFormDescriptor }`, `ReceiptFormRejected { expected_slot: EntropySlot }`, `MalformedRequestRejected { error: EntropyDeclarationError }`, and `FaultInjected { fault: EntropySubstituteFaultKind }`.
//!   - `EntropySubstituteCallRecord` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`) recording `pub call_index: u64`, `pub idempotency_key: StageIdempotencyKey`, `pub plan_params: EntropyPlanParams`, `pub request_form: EntropyRequestFormDescriptor`, and `pub outcome: EntropySubstituteRecordedOutcome`.
//!   - `EntropySubstituteSnapshot` (`Clone`, `Debug`, `PartialEq`, `Eq`) recording `pub effective_declaration: EntropyDeclaration`, `pub handle_scope: EntropyHandleScope`, `pub seed: u64` (`0_u64` when initialized in an unseeded dedicated refusal state), `pub total_call_count: u64`, `pub emitted_draw_count: u64`, `pub next_draw_sequence: u64`, `pub active_mode: EntropySubstituteActiveMode`, and `pub recorded_calls: Vec<EntropySubstituteCallRecord>` (chronologically ordered by `call_index`, preserving every invocation record in arrival order).
//! - Secret-free direct administration error `EntropySubstituteError` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`, zero `Arc` or `Rc`) enumerating `HandleScopeValidation(EntropyDeclarationError)`, `ZeroInjectedFaultCount`, and `StateLockPoisoned`.
//! - Secret-free opaque port member error `EntropySubstituteMemberError` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`, zero `Arc` or `Rc`) enumerating `MalformedRequestReceipt(EntropyDeclarationError)`, `InjectedFault { fault: EntropySubstituteFaultKind, call_index: u64 }`, `CallHistoryCapacityReached { max_recorded_calls: usize }`, `SequenceCounterOverflow`, `StreamDerivation(SecretWrapperError)`, `DrawEncoding(EntropyDeclarationError)`, and `StateLockPoisoned` (carried inside `EntropyError` via `EntropyError::from_member_source` and recoverable by reference via `EntropyError::downcast_member_source::<EntropySubstituteMemberError>`).
//! - Stateful port substitute `EntropyPortSubstitute` (`Send + Sync`, custom secret-free `std::fmt::Debug`, implementing `IEntropyPort` from [`crate::port`]):
//!   - Constructed from `EntropyPortSubstituteConstructorParams` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `Hash`: `pub declaration: EntropyDeclaration`, `pub handle_scope: EntropyHandleScope`, `pub initial_state: EntropySubstituteInitialState`) via `EntropyPortSubstitute::try_new(params: EntropyPortSubstituteConstructorParams) -> EntropyPortSubstituteReturn` (`Result<EntropyPortSubstitute, EntropySubstituteError>`), narrowing `params.declaration` to `params.handle_scope` via `EntropyDeclaration::try_with_handle_scope` so every draw enforces holder-scoped least-authority bounds.
//!   - Guards mutable state behind a single private `std::sync::Mutex` (requiring no lock-acquisition order across multiple locks) whose `MutexGuard` is acquired, mutated, and dropped within synchronous lexical scope prior to returning `EntropyCallFuture` so zero lock guard spans an await point, exposing `effective_declaration(&self) -> EntropyDeclaration`, `handle_scope(&self) -> EntropyHandleScope`, `inject_fault(&self, directive: EntropySubstituteFaultDirective) -> EntropySubstituteControlReturn` (`Result<EntropySubstituteActiveMode, EntropySubstituteError>`), and `snapshot(&self) -> EntropySubstituteSnapshotReturn` (`Result<EntropySubstituteSnapshot, EntropySubstituteError>`).
//!   - Derives deterministic random draw bytes in `64`-byte (`KEYED_DIGEST_BYTE_LENGTH`) blocks through `SecretWrapper::keyed_digest` (`NIST SP 800-185` `KMAC256` from [`boundary_wrappers::secret_wrapper`]) keyed exclusively on `(seed, draw_sequence, block_index, draw_byte_length)` and advancing `next_draw_sequence` on each emitted draw, keeping seeded known-answer replay invariant to caller timestamps in `StageIdempotencyKey` while guaranteeing consecutive draws never repeat even under identical `StageIdempotencyKey` and `EntropyRequestProduct` inputs.
//! - Reusable port-contract test runner executing over `EntropyPortSubstitute` in `entropy-port`, over OS entropy adapters against deterministic local fixtures in adapter package checks, and over live OS randomness in scheduled `orchestrate` live verification:
//!   - Probe constants `MIN_NON_REPETITION_WINDOW_BYTE_LENGTH: usize = 16` (`128`-bit minimum aggregate window width bounding live OS random collision probability to `<= 2^-128` across every valid `EntropyDrawBounds`, including `[1, 1]`), `DEFAULT_NON_REPETITION_PROBE_BYTE_LENGTH: usize = 32` (`256`-bit single-draw target clamped into `declaration.draw_bounds()` across both `min_draw_byte_length()` and `max_draw_byte_length()`), `ENTROPY_PORT_CONTRACT_CHILD_LABEL: &[u8; 35] = b"chaintorrent.entropy_port.contract."` (within `1..=MAX_CHILD_IDENTITY_LABEL_BYTE_LENGTH` for `StageIdempotencyKey::derive_child`), `ENTROPY_PORT_CONTRACT_FINGERPRINT_KEY: &[u8; 32] = b"chaintorrent.ep.contract.fp.key."`, and `ENTROPY_PORT_CONTRACT_FINGERPRINT_CUSTOMIZATION: &[u8; 38] = b"chaintorrent.entropy_port.contract.fp."`.
//!   - Closed verification-mode descriptors `EntropyPortDeterminismMode` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, `ALL`: `VerifySeededReplayParity`, `LiveNonRepeatingEntropy`) and `EntropyPortFaultContractMode` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, `ALL`: `VerifyPreEffectMemberFault`, `OmitLiveFaultInjection`).
//!   - Four-slot collaborator struct `EntropyPortContractDeps` (`Clone`, custom `std::fmt::Debug` emitting handle-presence flags alone without requiring `Debug` on `dyn IEntropyPort`) holding `pub active_member: std::sync::Arc<dyn IEntropyPort>`, `pub narrowed_scope_member: Option<std::sync::Arc<dyn IEntropyPort>>`, `pub pre_effect_fault_member: Option<std::sync::Arc<dyn IEntropyPort>>`, and `pub deterministic_replay_peer: Option<std::sync::Arc<dyn IEntropyPort>>` (typed exclusively by `IEntropyPort`, never by `EntropyPortSubstitute` or any adapter struct, with every supplied handle invoked on its corresponding branch and any unaligned `Some`/`None` pairing refused fail-closed).
//!   - Four-slot parameter struct `EntropyPortContractParams` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `Hash`: `pub declaration: EntropyDeclaration`, `pub seed: u64`, `pub interior_sample_count: usize` bounded to `0..=MAX_ENTROPY_CONTRACT_INTERIOR_SAMPLE_COUNT` from [`crate::call`], `pub narrowed_handle_scope: Option<EntropyHandleScope>`, `pub determinism_mode: EntropyPortDeterminismMode`, `pub fault_mode: EntropyPortFaultContractMode`) paired with payload struct `EntropyPortContractPayload` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `Hash`: `pub idempotency_key: StageIdempotencyKey`).
//!   - Two-arm outcome `EntropyPortContractReturn = Result<EntropyPortContractSuccessReturn, EntropyPortContractErrorReturn>`, sendable future alias `EntropyPortContractFuture<'a> = std::pin::Pin<Box<dyn std::future::Future<Output = EntropyPortContractReturn> + Send + 'a>>`, higher-ranked function-pointer alias `EntropyPortContractFn = for<'a> fn(&'a EntropyPortContractDeps, EntropyPortContractParams, EntropyPortContractPayload) -> EntropyPortContractFuture<'a>`, and primary standalone entrypoint `run_entropy_port_contract<'a>(deps: &'a EntropyPortContractDeps, params: EntropyPortContractParams, payload: EntropyPortContractPayload) -> EntropyPortContractFuture<'a>`:
//!     - `EntropyPortContractSuccessReturn` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `Hash`) reporting `pub verified_producer_sample_count: usize`, `pub verified_consumer_accepted_count: usize`, `pub verified_consumer_boundary_refusal_count: usize`, `pub verified_consumer_malformed_refusal_count: usize`, `pub verified_non_repetition_window_draws: usize`, `pub verified_narrowed_scope_checks: usize`, `pub verified_pre_effect_fault_checks: usize`, and `pub verified_replay_parity_draws: usize`.
//!     - `EntropyPortContractErrorReturn` (`Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`, uniquely owned without `Clone`, `Arc`, or `Rc`, dropping any unexpected `EntropyOutput` or `EntropyDrawView` immediately so zero secret bytes enter any error):
//!       - Pre-flight and collaborator-alignment variants: `InteriorSampleCountExceedsMaximum { requested_count: usize, max_count: usize }`, `InvalidNarrowedHandleScope(EntropyDeclarationError)`, `NarrowedScopeDoesNotRestrictDeclaration { declaration_bounds: EntropyDrawBounds }`, `MissingNarrowedScopeMember`, `UnexpectedNarrowedScopeMember`, `MissingReplayPeerMember`, `UnexpectedReplayPeerForLiveMode`, `AliasedReplayPeerHandle`, `MissingPreEffectFaultMember`, and `UnexpectedFaultMemberWhenOmitted`.
//!       - Dispatch, seeded replay-parity, and delegated contract variants: `UnselectedDispatchAccepted { identifier: EntropyIdentifier, output_forms: EntropyOutputForms }`, `UnexpectedUnselectedDispatchError { identifier: EntropyIdentifier, error: EntropyError }`, `ReplayPeerCall { draw_byte_length: usize, error: EntropyError }`, `ReplayPeerOutputMismatch { draw_index: usize, expected_form: EntropyDrawFormDescriptor, actual_form: EntropyDrawFormDescriptor }`, `ProducerContract(EntropyProducerContractErrorReturn)`, and `ConsumerContract(EntropyConsumerContractErrorReturn)`.
//!       - Active-probe, memory-only custody, and fingerprinting variants: `ProbeFixtureEncoding(EntropyDeclarationError)`, `ChildKeyDerivation(IdempotencyPrimitiveError)`, `ActiveMemberProbeCall { draw_byte_length: usize, error: EntropyError }`, `ActiveMemberReceiptDecode { expected_form: EntropyDrawFormDescriptor, error: EntropyDeclarationError }`, `MemoryOnlyCustodyUnexpectedlyAdmitted { form_descriptor: SecretFormDescriptor }`, `UnexpectedMemoryOnlyCustodyError { form_descriptor: SecretFormDescriptor, error: SecretWrapperError }`, `DrawKeyedDigest(EntropyDeclarationError)`, `DrawInputFingerprint(IdempotencyPrimitiveError)`, and `RepeatedConsecutiveDrawWindow { window_byte_length: usize, draws_per_window: usize }`.
//!       - Narrowed-scope, fault-member, and counter variants: `NarrowedScopeInBoundsCall { draw_byte_length: usize, error: EntropyError }`, `NarrowedScopeInBoundsReceiptDecode { expected_form: EntropyDrawFormDescriptor, error: EntropyDeclarationError }`, `NarrowedScopeOutOfScopeAccepted { excluded_draw_byte_length: usize, allowed_bounds: EntropyDrawBounds, output_forms: EntropyOutputForms }`, `UnexpectedNarrowedScopeRefusal { excluded_draw_byte_length: usize, allowed_bounds: EntropyDrawBounds, error: EntropyError }`,
//!         `FaultMemberBoundaryAccepted { request_form: EntropyRequestFormDescriptor, output_forms: EntropyOutputForms }`, `UnexpectedFaultMemberBoundaryError { request_form: EntropyRequestFormDescriptor, error: EntropyError }`, `PreEffectFaultUnexpectedlySucceeded { request_form: EntropyRequestFormDescriptor, output_forms: EntropyOutputForms }`, `UnexpectedPreEffectFaultError { request_form: EntropyRequestFormDescriptor, error: EntropyError }`, and `SampleCounterOverflow`.
//! - `#[cfg(any(test, feature = "test-support"))]` owned-object builders and function mock in `mock.rs` (with zero invalidators on trusted in-process configuration, observation, and contract structs):
//!   - Substitute and observation builders: `EntropyPortSubstituteConstructorParamsOverrides`, `build_entropy_port_substitute_constructor_params` (defaulting `handle_scope` from the resolved `declaration.draw_bounds()` whenever `overrides.handle_scope` is `None`), `build_entropy_port_substitute` (constructing a real `EntropyPortSubstitute` via `EntropyPortSubstitute::try_new`), `EntropySubstituteCallRecordOverrides`, `build_entropy_substitute_call_record`, `EntropySubstituteSnapshotOverrides`, and `build_entropy_substitute_snapshot`.
//!   - Port-contract collaborator builder: `EntropyPortContractDepsOverrides` (`Clone`, `Default`, holding optional `narrowed_scope_member`, `pre_effect_fault_member`, and `deterministic_replay_peer` handles defaulting to `None`, while required `active_member: std::sync::Arc<dyn IEntropyPort>` is taken as a handed leading parameter in field order by `build_entropy_port_contract_deps(active_member: std::sync::Arc<dyn IEntropyPort>, overrides: EntropyPortContractDepsOverrides) -> EntropyPortContractDeps`).
//!   - Port-contract parameter, payload, and outcome builders plus mock: `EntropyPortContractParamsOverrides` (defaulting to `LiveNonRepeatingEntropy`, `OmitLiveFaultInjection`, and `narrowed_handle_scope: None` to match `EntropyPortContractDepsOverrides::default()`), `build_entropy_port_contract_params`, `EntropyPortContractPayloadOverrides`, `build_entropy_port_contract_payload`, `EntropyPortContractSuccessReturnOverrides`, `build_entropy_port_contract_success_return`, and `mock_run_entropy_port_contract`.
//!
//! Requirements:
//! - `CR-05`
//!
//! Branches (`EntropySubstituteFaultKind::name` and `EntropySubstituteFaultKind::fmt` for `std::fmt::Display`):
//! - `BRANCH-FAULT-KIND-SPELLING`:
//!   Condition: `self` is any closed `EntropySubstituteFaultKind` variant (`OsSourceUnavailable`, `PreDrawDeadlineElapsed`, or `KernelReadInterrupted`).
//!   Decision: exhaustive `match` maps each variant to `"os_source_unavailable"`, `"pre_draw_deadline_elapsed"`, or `"kernel_read_interrupted"`.
//!   Dependency: none.
//!   Outcome: returns the variant's canonical `&'static str` spelling.
//! - `BRANCH-FAULT-KIND-DISPLAY`:
//!   Condition: `EntropySubstituteFaultKind` formatted via `std::fmt::Display`.
//!   Decision: writes the canonical spelling returned by `self.name()`.
//!   Dependency: `EntropySubstituteFaultKind::name` and `std::fmt::Formatter::write_str`.
//!   Outcome: writes the secret-free fault-kind identifier spelling and returns `std::fmt::Result`.
//!
//! Branches (`EntropyPortSubstitute::try_new`):
//! - `BRANCH-SUBSTITUTE-TRY-NEW-HANDLE-SCOPE-EXCEEDS-BOUNDS`:
//!   Condition: `params.declaration.try_with_handle_scope(params.handle_scope)` returns `Err(error)` because `params.handle_scope.allowed_draw_bounds()` widens beyond `params.declaration.draw_bounds()`.
//!   Decision: refuses substitute construction fail-closed and carries `EntropyDeclarationError` intact inside `EntropySubstituteError::HandleScopeValidation`.
//!   Dependency: `EntropyDeclaration::try_with_handle_scope`.
//!   Outcome: returns `Err(EntropySubstituteError::HandleScopeValidation(error))`.
//! - `BRANCH-SUBSTITUTE-TRY-NEW-SEEDED-HEALTHY`:
//!   Condition: `params.declaration.try_with_handle_scope(params.handle_scope)` returns `Ok(effective_declaration)` and `params.initial_state` matches `EntropySubstituteInitialState::SeededHealthy { seed }`.
//!   Decision: constructs `EntropyPortSubstitute` storing `effective_declaration`, `params.handle_scope`, and single-`Mutex` state initialized with `seed`, `total_call_count: 0`, `emitted_draw_count: 0`, `next_draw_sequence: 0`, `active_mode: EntropySubstituteActiveMode::Healthy`, and empty `recorded_calls`.
//!   Dependency: `EntropyDeclaration::try_with_handle_scope` and `std::sync::Mutex::new`.
//!   Outcome: returns `Ok(EntropyPortSubstitute)` ready for deterministic seeded draws within `effective_declaration.draw_bounds()`.
//! - `BRANCH-SUBSTITUTE-TRY-NEW-DEDICATED-PERSISTENT-FAULT`:
//!   Condition: `params.declaration.try_with_handle_scope(params.handle_scope)` returns `Ok(effective_declaration)` and `params.initial_state` matches `AlwaysUnavailable`, `DeadlineAlwaysElapsed`, or `ReadAlwaysInterrupted`.
//!   Decision: exhaustive `match` maps `AlwaysUnavailable` to `EntropySubstituteFaultKind::OsSourceUnavailable`, `DeadlineAlwaysElapsed` to `EntropySubstituteFaultKind::PreDrawDeadlineElapsed`, and `ReadAlwaysInterrupted` to `EntropySubstituteFaultKind::KernelReadInterrupted`, initializing `seed: 0_u64`, zero counters, `active_mode: EntropySubstituteActiveMode::PersistentFault { fault }`, and empty `recorded_calls`.
//!   Dependency: `EntropyDeclaration::try_with_handle_scope` and `std::sync::Mutex::new`.
//!   Outcome: returns `Ok(EntropyPortSubstitute)` in the dedicated outer-edge `PersistentFault` state.
//! - `BRANCH-SUBSTITUTE-TRY-NEW-FAIL-AFTER-HEALTHY-DRAWS`:
//!   Condition: `params.declaration.try_with_handle_scope(params.handle_scope)` returns `Ok(effective_declaration)` and `params.initial_state` matches `EntropySubstituteInitialState::FailAfterHealthyDraws { seed, healthy_draw_budget, fault }`.
//!   Decision: initializes `seed`, zero counters, and empty `recorded_calls`, normalizing `healthy_draw_budget == 0` to `EntropySubstituteActiveMode::PersistentFault { fault }` and `healthy_draw_budget >= 1` to `EntropySubstituteActiveMode::HealthyDrawBudgetCountdown { remaining_healthy_draws: healthy_draw_budget, fault }`.
//!   Dependency: `EntropyDeclaration::try_with_handle_scope` and `std::sync::Mutex::new`.
//!   Outcome: returns `Ok(EntropyPortSubstitute)` configured to emit `healthy_draw_budget` seeded draws and latch `fault` thereafter.
//! - `BRANCH-SUBSTITUTE-TRY-NEW-TRANSIENT-FAULTS-THEN-HEALTHY`:
//!   Condition: `params.declaration.try_with_handle_scope(params.handle_scope)` returns `Ok(effective_declaration)` and `params.initial_state` matches `EntropySubstituteInitialState::TransientFaultsThenHealthy { seed, remaining_fault_count, fault }`.
//!   Decision: initializes `seed`, zero counters, and empty `recorded_calls`, normalizing `remaining_fault_count == 0` to `EntropySubstituteActiveMode::Healthy` and `remaining_fault_count >= 1` to `EntropySubstituteActiveMode::TransientFaultCountdown { remaining_fault_count, fault }`.
//!   Dependency: `EntropyDeclaration::try_with_handle_scope` and `std::sync::Mutex::new`.
//!   Outcome: returns `Ok(EntropyPortSubstitute)` configured to raise `remaining_fault_count` pre-effect faults before transitioning automatically to seeded draws.
//!
//! Branches (`EntropyPortSubstitute::effective_declaration`, `EntropyPortSubstitute::handle_scope`, and `EntropyPortSubstitute::fmt` for `std::fmt::Debug`):
//! - `BRANCH-SUBSTITUTE-INSPECT-DECLARATION-AND-SCOPE`:
//!   Condition: `EntropyPortSubstitute` borrowed by shared reference via `effective_declaration` or `handle_scope`.
//!   Decision: reads immutable `effective_declaration` or `handle_scope` by copy without acquiring the internal `Mutex`.
//!   Dependency: none.
//!   Outcome: returns `EntropyDeclaration` or `EntropyHandleScope` by value.
//! - `BRANCH-SUBSTITUTE-DEBUG-SECRET-FREE`:
//!   Condition: `EntropyPortSubstitute` formatted via `std::fmt::Debug`.
//!   Decision: emits `effective_declaration` and `handle_scope` together with non-secret counters (`total_call_count`, `emitted_draw_count`, `next_draw_sequence`, `active_mode`, and `recorded_call_count`) when `self.state.lock()` succeeds or `lock_poisoned: true` when poisoned, dropping any `MutexGuard` before returning and omitting `seed` and any secret draw material.
//!   Dependency: `std::sync::Mutex::lock` and `std::fmt::Formatter::debug_struct`.
//!   Outcome: writes secret-free substitute diagnostic output and returns `std::fmt::Result`.
//!
//! Branches (`EntropyPortSubstitute::inject_fault` and `EntropyPortSubstitute::snapshot`):
//! - `BRANCH-SUBSTITUTE-INJECT-FAULT-ZERO-COUNT`:
//!   Condition: `directive` matches `EntropySubstituteFaultDirective::FailNextDraws { count: 0, .. }`.
//!   Decision: refuses a zero-count transient fault injection prior to locking mutable state so no-op fault directives never pass silently.
//!   Dependency: none.
//!   Outcome: returns `Err(EntropySubstituteError::ZeroInjectedFaultCount)`.
//! - `BRANCH-SUBSTITUTE-CONTROL-LOCK-POISONED`:
//!   Condition: `self.state.lock()` returns `Err(_)` during an admitted `inject_fault` directive or `snapshot` call.
//!   Decision: confines the non-`'static` `PoisonError` locally without panicking or unwrapping.
//!   Dependency: `std::sync::Mutex::lock`.
//!   Outcome: returns `Err(EntropySubstituteError::StateLockPoisoned)`.
//! - `BRANCH-SUBSTITUTE-INJECT-FAULT-RESTORE-HEALTHY`:
//!   Condition: `directive` matches `EntropySubstituteFaultDirective::RestoreHealthy` and `self.state.lock()` succeeds.
//!   Decision: sets `active_mode = EntropySubstituteActiveMode::Healthy` while preserving `seed`, `total_call_count`, `emitted_draw_count`, `next_draw_sequence`, and `recorded_calls`, then drops the `MutexGuard`.
//!   Dependency: `std::sync::Mutex::lock`.
//!   Outcome: returns `Ok(EntropySubstituteActiveMode::Healthy)`.
//! - `BRANCH-SUBSTITUTE-INJECT-FAULT-TRANSIENT-COUNTDOWN`:
//!   Condition: `directive` matches `EntropySubstituteFaultDirective::FailNextDraws { count, fault }` with `count >= 1` and `self.state.lock()` succeeds.
//!   Decision: sets `active_mode = EntropySubstituteActiveMode::TransientFaultCountdown { remaining_fault_count: count, fault }` while preserving `seed`, `next_draw_sequence`, and `recorded_calls`, then drops the `MutexGuard`.
//!   Dependency: `std::sync::Mutex::lock`.
//!   Outcome: returns `Ok(EntropySubstituteActiveMode::TransientFaultCountdown { remaining_fault_count: count, fault })`.
//! - `BRANCH-SUBSTITUTE-INJECT-FAULT-LATCH-PERSISTENT`:
//!   Condition: `directive` matches `EntropySubstituteFaultDirective::LatchPersistentFault { fault }` and `self.state.lock()` succeeds.
//!   Decision: sets `active_mode = EntropySubstituteActiveMode::PersistentFault { fault }` while preserving `seed`, `next_draw_sequence`, and `recorded_calls`, then drops the `MutexGuard`.
//!   Dependency: `std::sync::Mutex::lock`.
//!   Outcome: returns `Ok(EntropySubstituteActiveMode::PersistentFault { fault })`.
//! - `BRANCH-SUBSTITUTE-INJECT-FAULT-AFTER-HEALTHY-BUDGET`:
//!   Condition: `directive` matches `EntropySubstituteFaultDirective::FailAfterRemainingHealthyDraws { healthy_draw_budget, fault }` and `self.state.lock()` succeeds.
//!   Decision: normalizes `healthy_draw_budget == 0` to `EntropySubstituteActiveMode::PersistentFault { fault }` and `healthy_draw_budget >= 1` to `EntropySubstituteActiveMode::HealthyDrawBudgetCountdown { remaining_healthy_draws: healthy_draw_budget, fault }`, preserving `seed`, `next_draw_sequence`, and `recorded_calls`, then drops the `MutexGuard`.
//!   Dependency: `std::sync::Mutex::lock`.
//!   Outcome: returns `Ok(active_mode)`.
//! - `BRANCH-SUBSTITUTE-SNAPSHOT-SECRET-FREE`:
//!   Condition: `EntropyPortSubstitute::snapshot` called while `self.state.lock()` succeeds.
//!   Decision: clones `recorded_calls` and copies `effective_declaration`, `handle_scope`, `seed`, `total_call_count`, `emitted_draw_count`, `next_draw_sequence`, and `active_mode` into `EntropySubstituteSnapshot`, dropping the `MutexGuard` prior to return.
//!   Dependency: `std::sync::Mutex::lock`.
//!   Outcome: returns `Ok(EntropySubstituteSnapshot)` carrying secret-free observation records.
//!
//! Branches (`<EntropyPortSubstitute as IEntropyPort>::invoke`):
//! - `BRANCH-SUBSTITUTE-INVOKE-LOCK-POISONED`:
//!   Condition: `self.state.lock()` returns `Err(_)`.
//!   Decision: confines the `PoisonError` locally without panicking and boxes `EntropySubstituteMemberError::StateLockPoisoned` via `EntropyError::from_member_source` under `EntropyDisposition::PreEffectFailure`.
//!   Dependency: `std::sync::Mutex::lock`, `EntropyError::from_member_source`, `std::future::ready`, and `Box::pin`.
//!   Outcome: returns `EntropyCallFuture` resolving to `Err(EntropyError)` (`EntropyDisposition::PreEffectFailure`, `EntropyCauseKind::MemberSource` carrying `EntropySubstituteMemberError::StateLockPoisoned`).
//! - `BRANCH-SUBSTITUTE-INVOKE-HISTORY-CAPACITY-REACHED`:
//!   Condition: `self.state.lock()` succeeds and `recorded_calls.len() >= MAX_ENTROPY_SUBSTITUTE_RECORDED_CALLS` (`4096`).
//!   Decision: drops the `MutexGuard` without mutating counters or history and wraps `EntropySubstituteMemberError::CallHistoryCapacityReached { max_recorded_calls: MAX_ENTROPY_SUBSTITUTE_RECORDED_CALLS }` under `EntropyDisposition::PreEffectFailure`.
//!   Dependency: `std::sync::Mutex::lock`, `EntropyError::from_member_source`, `std::future::ready`, and `Box::pin`.
//!   Outcome: returns `EntropyCallFuture` resolving to `Err(EntropyError)` (`EntropyDisposition::PreEffectFailure`, `EntropySubstituteMemberError::CallHistoryCapacityReached`).
//! - `BRANCH-SUBSTITUTE-INVOKE-COUNTER-OVERFLOW`:
//!   Condition: `self.state.lock()` succeeds with `recorded_calls.len() < MAX_ENTROPY_SUBSTITUTE_RECORDED_CALLS`, and checked arithmetic over `total_call_count`, `emitted_draw_count`, `next_draw_sequence`, `block_index`, or `u32::try_from(draw_byte_length)` overflows.
//!   Decision: drops the `MutexGuard` without committing partial counter mutations and wraps `EntropySubstituteMemberError::SequenceCounterOverflow` under `EntropyDisposition::PreEffectFailure`.
//!   Dependency: `u64::checked_add`, `usize::checked_sub`, `u32::try_from`, `EntropyError::from_member_source`, `std::future::ready`, and `Box::pin`.
//!   Outcome: returns `EntropyCallFuture` resolving to `Err(EntropyError)` (`EntropyDisposition::PreEffectFailure`, `EntropySubstituteMemberError::SequenceCounterOverflow`).
//! - `BRANCH-SUBSTITUTE-INVOKE-RECEIPT-FORM-REFUSAL`:
//!   Condition: `accept_entropy` over `self.effective_declaration`, `params.plan_params`, and `input.input_forms()` from `EntropyInvocationEnvelope::Fresh(input)` returns `Err(_)` (including any width outside the holder's narrowed `EntropyHandleScope` or any cross-slot width mismatch).
//!   Decision: advances `total_call_count` via `u64::checked_add`, appends `EntropySubstituteCallRecord` with `EntropySubstituteRecordedOutcome::ReceiptFormRejected { expected_slot: EntropySlot::Request }` without advancing `next_draw_sequence` or `active_mode`, drops the `MutexGuard`, and refuses before decoding via `EntropyError::from_refusal_detail`.
//!   Dependency: `EntropyInput::input_forms`, `accept_entropy`, `u64::checked_add`, `EntropyError::from_refusal_detail`, `std::future::ready`, and `Box::pin`.
//!   Outcome: returns `EntropyCallFuture` resolving to `Err(EntropyError)` pairing `EntropyDisposition::ValueRefusal` with `EntropyRefusalDetail::ReceiptFormRefusal { expected_slot: EntropySlot::Request }`.
//! - `BRANCH-SUBSTITUTE-INVOKE-MALFORMED-REQUEST-REFUSAL`:
//!   Condition: `accept_entropy` returns `Ok(_)` and `input.request.decode_receipt(input_forms.request)` returns `Err(declaration_error)`.
//!   Decision: advances `total_call_count` via `u64::checked_add`, appends `EntropySubstituteCallRecord` with `EntropySubstituteRecordedOutcome::MalformedRequestRejected { error: declaration_error }` without advancing `next_draw_sequence` or `active_mode`, drops the `MutexGuard`, and boxes `EntropySubstituteMemberError::MalformedRequestReceipt(declaration_error)` under `EntropyDisposition::ValueRefusal`.
//!   Dependency: `accept_entropy`, `EntropyRequestProduct::decode_receipt`, `u64::checked_add`, `EntropyError::from_member_source`, `std::future::ready`, and `Box::pin`.
//!   Outcome: returns `EntropyCallFuture` resolving to `Err(EntropyError)` (`EntropyDisposition::ValueRefusal`, `EntropyCauseKind::MemberSource` carrying `EntropySubstituteMemberError::MalformedRequestReceipt(declaration_error)`).
//! - `BRANCH-SUBSTITUTE-INVOKE-PERSISTENT-PRE-EFFECT-FAULT`:
//!   Condition: receipt validation (`accept_entropy` and `EntropyRequestProduct::decode_receipt`) succeeds and `active_mode` matches `EntropySubstituteActiveMode::PersistentFault { fault }`.
//!   Decision: advances `total_call_count` via `u64::checked_add`, appends `EntropySubstituteCallRecord` with `EntropySubstituteRecordedOutcome::FaultInjected { fault }` while keeping `next_draw_sequence`, `emitted_draw_count`, and `PersistentFault { fault }` unchanged, drops the `MutexGuard`, and boxes `EntropySubstituteMemberError::InjectedFault { fault, call_index }` under `EntropyDisposition::PreEffectFailure`.
//!   Dependency: `u64::checked_add`, `EntropyError::from_member_source`, `std::future::ready`, and `Box::pin`.
//!   Outcome: returns `EntropyCallFuture` resolving to `Err(EntropyError)` (`EntropyDisposition::PreEffectFailure`, `EntropyCauseKind::MemberSource` carrying `EntropySubstituteMemberError::InjectedFault { fault, call_index }`).
//! - `BRANCH-SUBSTITUTE-INVOKE-TRANSIENT-FAULT-COUNTDOWN`:
//!   Condition: receipt validation succeeds and `active_mode` matches `EntropySubstituteActiveMode::TransientFaultCountdown { remaining_fault_count, fault }` with `remaining_fault_count >= 1`.
//!   Decision: decrements `remaining_fault_count` via `usize::checked_sub(1)` (transitioning `active_mode` to `EntropySubstituteActiveMode::Healthy` when the decremented count reaches `0` or retaining `TransientFaultCountdown` otherwise), advances `total_call_count` without advancing `next_draw_sequence`, records `EntropySubstituteRecordedOutcome::FaultInjected { fault }`, drops the `MutexGuard`, and boxes `EntropySubstituteMemberError::InjectedFault { fault, call_index }` under `EntropyDisposition::PreEffectFailure`.
//!   Dependency: `usize::checked_sub`, `u64::checked_add`, `EntropyError::from_member_source`, `std::future::ready`, and `Box::pin`.
//!   Outcome: returns `EntropyCallFuture` resolving to `Err(EntropyError)` (`EntropyDisposition::PreEffectFailure`, `EntropyCauseKind::MemberSource` carrying `EntropySubstituteMemberError::InjectedFault { fault, call_index }`).
//! - `BRANCH-SUBSTITUTE-INVOKE-HEALTHY-BUDGET-EXHAUSTED-FAULT`:
//!   Condition: receipt validation succeeds and `active_mode` matches `EntropySubstituteActiveMode::HealthyDrawBudgetCountdown { remaining_healthy_draws: 0, fault }`.
//!   Decision: latches `active_mode = EntropySubstituteActiveMode::PersistentFault { fault }`, advances `total_call_count` without advancing `next_draw_sequence`, records `EntropySubstituteRecordedOutcome::FaultInjected { fault }`, drops the `MutexGuard`, and boxes `EntropySubstituteMemberError::InjectedFault { fault, call_index }` under `EntropyDisposition::PreEffectFailure`.
//!   Dependency: `u64::checked_add`, `EntropyError::from_member_source`, `std::future::ready`, and `Box::pin`.
//!   Outcome: returns `EntropyCallFuture` resolving to `Err(EntropyError)` (`EntropyDisposition::PreEffectFailure`, `EntropyCauseKind::MemberSource` carrying `EntropySubstituteMemberError::InjectedFault { fault, call_index }`).
//! - `BRANCH-SUBSTITUTE-INVOKE-STREAM-OR-ENCODING-FAILURE`:
//!   Condition: receipt validation succeeds in a draw-emitting mode (`Healthy`, `TransientFaultCountdown` with `remaining_fault_count == 0`, or `HealthyDrawBudgetCountdown` with `remaining_healthy_draws >= 1`), and `SecretWrapper::try_new`, `SecretWrapper::keyed_digest`, or `EntropyDrawProduct::encode` returns `Err(error)`.
//!   Decision: overwrites any partial derived byte buffer with `0_u8`, drops the `MutexGuard` without advancing `next_draw_sequence` or `emitted_draw_count`, and boxes `EntropySubstituteMemberError::StreamDerivation` or `EntropySubstituteMemberError::DrawEncoding` under `EntropyDisposition::PreEffectFailure`.
//!   Dependency: `SecretWrapper::try_new`, `SecretWrapper::keyed_digest`, `EntropyDrawProduct::encode`, `EntropyError::from_member_source`, `std::future::ready`, and `Box::pin`.
//!   Outcome: returns `EntropyCallFuture` resolving to `Err(EntropyError)` (`EntropyDisposition::PreEffectFailure`, `EntropyCauseKind::MemberSource`).
//! - `BRANCH-SUBSTITUTE-INVOKE-SEEDED-DRAW-SUCCESS`:
//!   Condition: receipt validation succeeds in a draw-emitting mode (`Healthy`, normalized zero-remaining `TransientFaultCountdown`, or `HealthyDrawBudgetCountdown` with `remaining_healthy_draws >= 1`) and deterministic `KMAC256` stream derivation and `EntropyDrawProduct::encode` succeed for `request_view.draw_byte_length`.
//!   Decision: derives `request_view.draw_byte_length` bytes across `64`-byte `SecretWrapper::keyed_digest` blocks keyed by `(ENTROPY_SUBSTITUTE_STREAM_KEY_PREFIX || seed.to_le_bytes(), ENTROPY_SUBSTITUTE_STREAM_CUSTOMIZATION, draw_sequence.to_le_bytes() || block_index.to_le_bytes() || u32::try_from(draw_byte_length).to_le_bytes())`, encodes `EntropyDrawProduct` under `computed_output_forms.random_bytes`, decrements any `HealthyDrawBudgetCountdown` via `usize::checked_sub(1)` (latching `PersistentFault { fault }` when `0`), advances `total_call_count`, `emitted_draw_count`, and `next_draw_sequence` via `u64::checked_add(1)`, records `EmittedDraw { draw_sequence, output_form: computed_output_forms.random_bytes }`, and drops the `MutexGuard` prior to returning the ready future.
//!   Dependency: `SecretWrapper::try_new`, `SecretWrapper::keyed_digest`, `EntropyDrawProduct::encode`, `usize::checked_sub`, `u64::checked_add`, `u32::try_from`, `std::future::ready`, and `Box::pin`.
//!   Outcome: returns `EntropyCallFuture` resolving directly to `Ok(EntropyOutput { random_bytes })`.
//!
//! Branches (`EntropySubstituteError` and `EntropySubstituteMemberError` `std::fmt::Display` and `std::error::Error::source`):
//! - `BRANCH-SUBSTITUTE-ERROR-DISPLAY-SECRET-FREE`:
//!   Condition: any `EntropySubstituteError` variant formatted via `std::fmt::Display`.
//!   Decision: exhaustive `match` formats non-secret handle-scope validation, zero-fault-count, or lock-poisoned diagnostics without reading or emitting any secret byte.
//!   Dependency: `EntropyDeclarationError::fmt` and `std::fmt::Formatter::write_fmt`.
//!   Outcome: writes a secret-free diagnostic message and returns `std::fmt::Result`.
//! - `BRANCH-SUBSTITUTE-ERROR-SOURCE-DELEGATE`:
//!   Condition: `std::error::Error::source` called on `EntropySubstituteError::HandleScopeValidation(inner)`.
//!   Decision: borrows `inner` as `&(dyn std::error::Error + 'static)` via implicit unsized coercion without `as` casts.
//!   Dependency: none.
//!   Outcome: returns `Some(&(dyn std::error::Error + 'static))`.
//! - `BRANCH-SUBSTITUTE-ERROR-SOURCE-LOCAL`:
//!   Condition: `std::error::Error::source` called on `EntropySubstituteError::ZeroInjectedFaultCount` or `EntropySubstituteError::StateLockPoisoned`.
//!   Decision: exhaustive `match` identifies no lower `std::error::Error` cause.
//!   Dependency: none.
//!   Outcome: returns `None`.
//! - `BRANCH-SUBSTITUTE-MEMBER-ERROR-DISPLAY-SECRET-FREE`:
//!   Condition: any `EntropySubstituteMemberError` variant formatted via `std::fmt::Display`.
//!   Decision: exhaustive `match` formats non-secret declaration, `EntropySubstituteFaultKind::name`, call index, history ceiling, counter-overflow, `SecretWrapperError`, or lock-poisoned diagnostics without emitting secret bytes.
//!   Dependency: `EntropySubstituteFaultKind::name`, `EntropyDeclarationError::fmt`, `SecretWrapperError::fmt`, and `std::fmt::Formatter::write_fmt`.
//!   Outcome: writes a secret-free diagnostic message and returns `std::fmt::Result`.
//! - `BRANCH-SUBSTITUTE-MEMBER-ERROR-SOURCE-DELEGATE`:
//!   Condition: `std::error::Error::source` called on `MalformedRequestReceipt(inner)`, `StreamDerivation(inner)`, or `DrawEncoding(inner)`.
//!   Decision: exhaustive `match` borrows the carried `EntropyDeclarationError` or `SecretWrapperError` as `&(dyn std::error::Error + 'static)` via implicit unsized coercion without `as` casts.
//!   Dependency: none.
//!   Outcome: returns `Some(&(dyn std::error::Error + 'static))`.
//! - `BRANCH-SUBSTITUTE-MEMBER-ERROR-SOURCE-LOCAL`:
//!   Condition: `std::error::Error::source` called on `InjectedFault`, `CallHistoryCapacityReached`, `SequenceCounterOverflow`, or `StateLockPoisoned`.
//!   Decision: exhaustive `match` identifies no lower `std::error::Error` cause.
//!   Dependency: none.
//!   Outcome: returns `None`.
//!
//! Branches (`EntropyPortContractDeps::fmt` for `std::fmt::Debug`):
//! - `BRANCH-PORT-CONTRACT-DEPS-DEBUG-PRESENCE-ONLY`:
//!   Condition: `EntropyPortContractDeps` formatted via `std::fmt::Debug`.
//!   Decision: emits boolean collaborator-presence fields `has_active_member` (`true`), `has_narrowed_scope_member` (`self.narrowed_scope_member.is_some()`), `has_pre_effect_fault_member` (`self.pre_effect_fault_member.is_some()`), and `has_deterministic_replay_peer` (`self.deterministic_replay_peer.is_some()`) via `std::fmt::Formatter::debug_struct` without requiring `Debug` on `dyn IEntropyPort` or inspecting member state.
//!   Dependency: `Option::is_some` and `std::fmt::Formatter::debug_struct`.
//!   Outcome: writes secret-free collaborator-presence diagnostic output and returns `std::fmt::Result`.
//!
//! Branches (`run_entropy_port_contract`):
//! - `BRANCH-PORT-CONTRACT-SAMPLE-COUNT-EXCEEDS-MAXIMUM`:
//!   Condition: `params.interior_sample_count > MAX_ENTROPY_CONTRACT_INTERIOR_SAMPLE_COUNT` (`64`).
//!   Decision: rejects unbounded interior sample count exceeding `MAX_ENTROPY_CONTRACT_INTERIOR_SAMPLE_COUNT` (`64`) prior to collaborator invocation.
//!   Dependency: `std::future::ready` and `Box::pin`.
//!   Outcome: returns `EntropyPortContractFuture` resolving to `Err(EntropyPortContractErrorReturn::InteriorSampleCountExceedsMaximum { requested_count: params.interior_sample_count, max_count: MAX_ENTROPY_CONTRACT_INTERIOR_SAMPLE_COUNT })`.
//! - `BRANCH-PORT-CONTRACT-INVALID-NARROWED-HANDLE-SCOPE`:
//!   Condition: `params.interior_sample_count <= MAX_ENTROPY_CONTRACT_INTERIOR_SAMPLE_COUNT`, `params.narrowed_handle_scope` is `Some(narrowed_scope)`, and `params.declaration.try_with_handle_scope(narrowed_scope)` returns `Err(error)`.
//!   Decision: refuses narrowed handle scope widening beyond `params.declaration.draw_bounds()` prior to collaborator invocation and carries `EntropyDeclarationError` intact.
//!   Dependency: `EntropyDeclaration::try_with_handle_scope`.
//!   Outcome: returns `EntropyPortContractFuture` resolving to `Err(EntropyPortContractErrorReturn::InvalidNarrowedHandleScope(error))`.
//! - `BRANCH-PORT-CONTRACT-UNRESTRICTED-NARROWED-HANDLE-SCOPE`:
//!   Condition: `params.narrowed_handle_scope` is `Some(narrowed_scope)` admitted by `params.declaration.try_with_handle_scope`, and `narrowed_scope.allowed_draw_bounds() == params.declaration.draw_bounds()`.
//!   Decision: refuses a vacuous narrowed handle scope that excludes zero widths of `params.declaration.draw_bounds()`.
//!   Dependency: `EntropyDeclaration::try_with_handle_scope`, `EntropyHandleScope::allowed_draw_bounds`, and `EntropyDeclaration::draw_bounds`.
//!   Outcome: returns `EntropyPortContractFuture` resolving to `Err(EntropyPortContractErrorReturn::NarrowedScopeDoesNotRestrictDeclaration { declaration_bounds: params.declaration.draw_bounds() })`.
//! - `BRANCH-PORT-CONTRACT-MISSING-NARROWED-SCOPE-MEMBER`:
//!   Condition: `params.narrowed_handle_scope` is `Some(narrowed_scope)` strictly restricting `params.declaration.draw_bounds()`, and `deps.narrowed_scope_member` is `None`.
//!   Decision: refuses missing narrowed collaborator handle fail-closed prior to member invocation.
//!   Dependency: none.
//!   Outcome: returns `EntropyPortContractFuture` resolving to `Err(EntropyPortContractErrorReturn::MissingNarrowedScopeMember)`.
//! - `BRANCH-PORT-CONTRACT-UNEXPECTED-NARROWED-SCOPE-MEMBER`:
//!   Condition: `params.narrowed_handle_scope` is `None` and `deps.narrowed_scope_member` is `Some(_)`.
//!   Decision: refuses unexercised narrowed collaborator handle so supplied `deps` handles are never ignored.
//!   Dependency: none.
//!   Outcome: returns `EntropyPortContractFuture` resolving to `Err(EntropyPortContractErrorReturn::UnexpectedNarrowedScopeMember)`.
//! - `BRANCH-PORT-CONTRACT-MISSING-REPLAY-PEER`:
//!   Condition: `params.determinism_mode` is `EntropyPortDeterminismMode::VerifySeededReplayParity` and `deps.deterministic_replay_peer` is `None`.
//!   Decision: refuses missing deterministic replay peer handle fail-closed prior to member invocation.
//!   Dependency: none.
//!   Outcome: returns `EntropyPortContractFuture` resolving to `Err(EntropyPortContractErrorReturn::MissingReplayPeerMember)`.
//! - `BRANCH-PORT-CONTRACT-UNEXPECTED-REPLAY-PEER`:
//!   Condition: `params.determinism_mode` is `EntropyPortDeterminismMode::LiveNonRepeatingEntropy` and `deps.deterministic_replay_peer` is `Some(_)`.
//!   Decision: refuses unexercised replay peer handle in live non-repeating verification mode.
//!   Dependency: none.
//!   Outcome: returns `EntropyPortContractFuture` resolving to `Err(EntropyPortContractErrorReturn::UnexpectedReplayPeerForLiveMode)`.
//! - `BRANCH-PORT-CONTRACT-ALIASED-REPLAY-PEER`:
//!   Condition: `params.determinism_mode` is `EntropyPortDeterminismMode::VerifySeededReplayParity`, `deps.deterministic_replay_peer` is `Some(peer)`, and `std::sync::Arc::ptr_eq(&deps.active_member, peer)` is `true`.
//!   Decision: refuses a shared `Arc` alias of `deps.active_member` because replay parity requires two independent identically seeded instances advancing in lockstep from matching initial state.
//!   Dependency: `std::sync::Arc::ptr_eq`.
//!   Outcome: returns `EntropyPortContractFuture` resolving to `Err(EntropyPortContractErrorReturn::AliasedReplayPeerHandle)`.
//! - `BRANCH-PORT-CONTRACT-MISSING-FAULT-MEMBER`:
//!   Condition: `params.fault_mode` is `EntropyPortFaultContractMode::VerifyPreEffectMemberFault` and `deps.pre_effect_fault_member` is `None`.
//!   Decision: refuses missing pre-effect fault collaborator handle fail-closed prior to member invocation.
//!   Dependency: none.
//!   Outcome: returns `EntropyPortContractFuture` resolving to `Err(EntropyPortContractErrorReturn::MissingPreEffectFaultMember)`.
//! - `BRANCH-PORT-CONTRACT-UNEXPECTED-FAULT-MEMBER`:
//!   Condition: `params.fault_mode` is `EntropyPortFaultContractMode::OmitLiveFaultInjection` and `deps.pre_effect_fault_member` is `Some(_)`.
//!   Decision: refuses unexercised pre-effect fault collaborator handle when live fault injection is omitted.
//!   Dependency: none.
//!   Outcome: returns `EntropyPortContractFuture` resolving to `Err(EntropyPortContractErrorReturn::UnexpectedFaultMemberWhenOmitted)`.
//! - `BRANCH-PORT-CONTRACT-UNSELECTED-DISPATCH-ACCEPTED`:
//!   Condition: pre-flight validation succeeds and invoking `call_entropy` over an empty `EntropyCallDeps` map (`EntropyMemberMap::new()`) for `params.declaration.identifier()` at `min_draw_byte_length` resolves to `Ok(output)`.
//!   Decision: records `output_forms = output.output_forms()`, drops `output` immediately to zeroize secret bytes, and refuses missing unselected-identifier protection.
//!   Dependency: `EntropyRequestProduct::encode`, `call_entropy`, and `EntropyOutput::output_forms`.
//!   Outcome: returns `EntropyPortContractFuture` resolving to `Err(EntropyPortContractErrorReturn::UnselectedDispatchAccepted { identifier: params.declaration.identifier(), output_forms })`.
//! - `BRANCH-PORT-CONTRACT-UNEXPECTED-UNSELECTED-DISPATCH-ERROR`:
//!   Condition: invoking `call_entropy` over an empty `EntropyCallDeps` map resolves to `Err(error)`, and `error.disposition() != EntropyDisposition::PreEffectFailure` or `error.refusal_detail() != Some(&EntropyRefusalDetail::UnselectedIdentifier { identifier: params.declaration.identifier() })`.
//!   Decision: rejects non-conformant unselected-identifier error classification, carrying `error` intact.
//!   Dependency: `call_entropy`, `EntropyError::disposition`, and `EntropyError::refusal_detail`.
//!   Outcome: returns `EntropyPortContractFuture` resolving to `Err(EntropyPortContractErrorReturn::UnexpectedUnselectedDispatchError { identifier: params.declaration.identifier(), error })`.
//! - `BRANCH-PORT-CONTRACT-REPLAY-PEER-CALL-ERROR`:
//!   Condition: `params.determinism_mode` is `EntropyPortDeterminismMode::VerifySeededReplayParity` (executed ahead of producer and consumer runners while `deps.active_member` and `peer` share untouched initial stream positions across `[min_draw_byte_length, max_draw_byte_length]` or two consecutive draws at `min_draw_byte_length`), `deps.active_member` resolves `call_entropy` to `Ok(active_output)`, and `peer` resolves `call_entropy` to `Err(error)`.
//!   Decision: drops `active_output` immediately to zeroize its private `SecretWrapper` and pairs `draw_byte_length` with the intact `EntropyError`.
//!   Dependency: `call_entropy`.
//!   Outcome: returns `EntropyPortContractFuture` resolving to `Err(EntropyPortContractErrorReturn::ReplayPeerCall { draw_byte_length, error })`.
//! - `BRANCH-PORT-CONTRACT-REPLAY-PEER-OUTPUT-MISMATCH`:
//!   Condition: under `EntropyPortDeterminismMode::VerifySeededReplayParity`, both `deps.active_member` and `peer` resolve lockstep draw `draw_index` to `Ok(active_output)` and `Ok(peer_output)`, and constant-time equality `active_output == peer_output` from [`crate::declaration`] evaluates to `false`.
//!   Decision: captures `expected_form = active_output.random_bytes.form_descriptor()` and `actual_form = peer_output.random_bytes.form_descriptor()`, drops both outputs immediately so zero secret bytes enter the error, and refuses non-deterministic replay divergence.
//!   Dependency: `call_entropy`, `PartialEq::eq` on `EntropyOutput`, and `EntropyDrawProduct::form_descriptor`.
//!   Outcome: returns `EntropyPortContractFuture` resolving to `Err(EntropyPortContractErrorReturn::ReplayPeerOutputMismatch { draw_index, expected_form, actual_form })`.
//! - `BRANCH-PORT-CONTRACT-PRODUCER-RUNNER-FAILURE`:
//!   Condition: `run_entropy_producer_contract` from [`crate::call`] over `EntropyCallDeps` registering `deps.active_member` under `params.declaration.identifier()` with `EntropyContractParams { declaration: params.declaration, seed: params.seed, interior_sample_count: params.interior_sample_count }` and `EntropyContractPayload { idempotency_key: payload.idempotency_key }` resolves to `Err(error)`.
//!   Decision: carries `EntropyProducerContractErrorReturn` intact without lossy conversion.
//!   Dependency: `run_entropy_producer_contract`.
//!   Outcome: returns `EntropyPortContractFuture` resolving to `Err(EntropyPortContractErrorReturn::ProducerContract(error))`.
//! - `BRANCH-PORT-CONTRACT-CONSUMER-RUNNER-FAILURE`:
//!   Condition: `run_entropy_producer_contract` succeeds and `run_entropy_consumer_contract` from [`crate::call`] over `deps.active_member` resolves to `Err(error)`.
//!   Decision: carries `EntropyConsumerContractErrorReturn` intact without lossy conversion.
//!   Dependency: `run_entropy_consumer_contract`.
//!   Outcome: returns `EntropyPortContractFuture` resolving to `Err(EntropyPortContractErrorReturn::ConsumerContract(error))`.
//! - `BRANCH-PORT-CONTRACT-PROBE-ENCODING-FAILURE`:
//!   Condition: `EntropyRequestProduct::encode` returns `Err(error)` while preparing an in-bounds `EntropyRequestProduct` fixture for unselected-dispatch, replay-parity, non-repetition, child-key, narrowed-scope, or pre-effect fault verification.
//!   Decision: aborts before the probe invocation and carries `EntropyDeclarationError` intact.
//!   Dependency: `EntropyRequestProduct::encode`.
//!   Outcome: returns `EntropyPortContractFuture` resolving to `Err(EntropyPortContractErrorReturn::ProbeFixtureEncoding(error))`.
//! - `BRANCH-PORT-CONTRACT-CHILD-KEY-DERIVATION-FAILURE`:
//!   Condition: `payload.idempotency_key.derive_child(ChildIdempotencyKeyParams { child_scope_kind: IdempotencyScopeKind::InnerFamilyCall, child_identity_label: ENTROPY_PORT_CONTRACT_CHILD_LABEL, issued_at_unix_millis: payload.idempotency_key.issued_at_unix_millis() })` returns `Err(error)`.
//!   Decision: surfaces `IdempotencyPrimitiveError` intact prior to the child-key draw probe.
//!   Dependency: `StageIdempotencyKey::issued_at_unix_millis` and `StageIdempotencyKey::derive_child`.
//!   Outcome: returns `EntropyPortContractFuture` resolving to `Err(EntropyPortContractErrorReturn::ChildKeyDerivation(error))`.
//! - `BRANCH-PORT-CONTRACT-ACTIVE-PROBE-CALL-ERROR`:
//!   Condition: `call_entropy` over `deps.active_member` resolves to `Err(error)` during seeded replay parity, consecutive non-repetition window collection, or child-key custody and fingerprinting verification.
//!   Decision: overwrites any accumulated temporary window buffer with `0_u8` in place and pairs `draw_byte_length` with the intact `EntropyError`.
//!   Dependency: `call_entropy` and `[u8]::fill`.
//!   Outcome: returns `EntropyPortContractFuture` resolving to `Err(EntropyPortContractErrorReturn::ActiveMemberProbeCall { draw_byte_length, error })`.
//! - `BRANCH-PORT-CONTRACT-ACTIVE-PROBE-RECEIPT-DECODE-FAILURE`:
//!   Condition: `call_entropy` over `deps.active_member` resolves to `Ok(output)` on a probe draw and `output.random_bytes.decode_receipt(expected_form)` returns `Err(error)`.
//!   Decision: zeroizes any temporary window buffer, drops `output` to scrub its private `SecretWrapper`, and carries `EntropyDeclarationError` intact.
//!   Dependency: `EntropyDrawProduct::decode_receipt`.
//!   Outcome: returns `EntropyPortContractFuture` resolving to `Err(EntropyPortContractErrorReturn::ActiveMemberReceiptDecode { expected_form, error })`.
//! - `BRANCH-PORT-CONTRACT-MEMORY-ONLY-CUSTODY-ADMITTED`:
//!   Condition: on the decoded child-key probe `EntropyDrawView`, `view.random_bytes.expose_for_custody()` unexpectedly returns `Ok(_)`.
//!   Decision: captures `form_descriptor = view.random_bytes.form_descriptor()`, drops `view` and `output` immediately to zeroize secret bytes, and refuses persistence admission of memory-only entropy material.
//!   Dependency: `SecretWrapper::expose_for_custody` and `SecretWrapper::form_descriptor`.
//!   Outcome: returns `EntropyPortContractFuture` resolving to `Err(EntropyPortContractErrorReturn::MemoryOnlyCustodyUnexpectedlyAdmitted { form_descriptor })`.
//! - `BRANCH-PORT-CONTRACT-UNEXPECTED-MEMORY-ONLY-CUSTODY-ERROR`:
//!   Condition: on the decoded child-key probe `EntropyDrawView`, `view.random_bytes.expose_for_custody()` returns `Err(error)` other than `SecretWrapperError::MemoryOnlySecretPersistenceRefused { material_kind: SecretMaterialKind::EntropyDraw }`.
//!   Decision: captures `form_descriptor = view.random_bytes.form_descriptor()`, drops `view` and `output` immediately to zeroize secret bytes, and surfaces the unexpected `SecretWrapperError` intact.
//!   Dependency: `SecretWrapper::expose_for_custody` and `SecretWrapper::form_descriptor`.
//!   Outcome: returns `EntropyPortContractFuture` resolving to `Err(EntropyPortContractErrorReturn::UnexpectedMemoryOnlyCustodyError { form_descriptor, error })`.
//! - `BRANCH-PORT-CONTRACT-DRAW-KEYED-DIGEST-FAILURE`:
//!   Condition: `output.random_bytes.keyed_digest(KeyedDigestParams { digest_key: ENTROPY_PORT_CONTRACT_FINGERPRINT_KEY, customization: ENTROPY_PORT_CONTRACT_FINGERPRINT_CUSTOMIZATION, context: &[] })` returns `Err(error)`.
//!   Decision: drops `view` and `output` immediately to zeroize secret bytes and carries `EntropyDeclarationError` intact.
//!   Dependency: `EntropyDrawProduct::keyed_digest`.
//!   Outcome: returns `EntropyPortContractFuture` resolving to `Err(EntropyPortContractErrorReturn::DrawKeyedDigest(error))`.
//! - `BRANCH-PORT-CONTRACT-DRAW-INPUT-FINGERPRINT-FAILURE`:
//!   Condition: `InputFingerprint::from_secret_wrapper(SecretInputFingerprintParams { secret: &view.random_bytes, digest_key: ENTROPY_PORT_CONTRACT_FINGERPRINT_KEY, customization: ENTROPY_PORT_CONTRACT_FINGERPRINT_CUSTOMIZATION, public_context: &[] })` returns `Err(error)`.
//!   Decision: drops `view` and `output` immediately to zeroize secret bytes and carries `IdempotencyPrimitiveError` intact.
//!   Dependency: `InputFingerprint::from_secret_wrapper`.
//!   Outcome: returns `EntropyPortContractFuture` resolving to `Err(EntropyPortContractErrorReturn::DrawInputFingerprint(error))`.
//! - `BRANCH-PORT-CONTRACT-REPEATED-CONSECUTIVE-WINDOW`:
//!   Condition: collecting an initial aggregate draw window and an immediately subsequent aggregate draw window from `deps.active_member` under identical `payload.idempotency_key` (each assembling `draws_per_window` draws of `probe_width = params.declaration.draw_bounds().max_draw_byte_length().min(DEFAULT_NON_REPETITION_PROBE_BYTE_LENGTH).max(params.declaration.draw_bounds().min_draw_byte_length())` so `window_byte_length >= MIN_NON_REPETITION_WINDOW_BYTE_LENGTH` (`16` bytes, `128` bits)) yields two equal byte slices under `subtle::ConstantTimeEq::ct_eq`.
//!   Decision: overwrites both temporary window buffers with `0_u8` in place before returning and refuses stale, constant, or key-replayed draw output without embedding secret bytes in the error.
//!   Dependency: `call_entropy`, `EntropyDrawProduct::decode_receipt`, `SecretWrapper::expose_secret_bytes`, and `subtle::ConstantTimeEq::ct_eq`.
//!   Outcome: returns `EntropyPortContractFuture` resolving to `Err(EntropyPortContractErrorReturn::RepeatedConsecutiveDrawWindow { window_byte_length, draws_per_window })`.
//! - `BRANCH-PORT-CONTRACT-NARROWED-SCOPE-IN-BOUNDS-CALL-ERROR`:
//!   Condition: `params.narrowed_handle_scope` is `Some(narrowed_scope)` with `deps.narrowed_scope_member` equal to `Some(narrowed_member)`, and `call_entropy` over `narrowed_member` at `narrowed_scope.allowed_draw_bounds().min_draw_byte_length()` or `max_draw_byte_length()` resolves to `Err(error)`.
//!   Decision: pairs the failing in-scope `draw_byte_length` with the intact `EntropyError`.
//!   Dependency: `EntropyHandleScope::allowed_draw_bounds`, `EntropyDrawBounds::min_draw_byte_length`, `EntropyDrawBounds::max_draw_byte_length`, and `call_entropy`.
//!   Outcome: returns `EntropyPortContractFuture` resolving to `Err(EntropyPortContractErrorReturn::NarrowedScopeInBoundsCall { draw_byte_length, error })`.
//! - `BRANCH-PORT-CONTRACT-NARROWED-SCOPE-IN-BOUNDS-DECODE-FAILURE`:
//!   Condition: `call_entropy` over `narrowed_member` at an in-scope endpoint resolves to `Ok(output)` and `output.random_bytes.decode_receipt(expected_form)` returns `Err(error)`.
//!   Decision: drops `output` immediately to zeroize secret bytes and carries `EntropyDeclarationError` intact.
//!   Dependency: `EntropyDrawProduct::decode_receipt`.
//!   Outcome: returns `EntropyPortContractFuture` resolving to `Err(EntropyPortContractErrorReturn::NarrowedScopeInBoundsReceiptDecode { expected_form, error })`.
//! - `BRANCH-PORT-CONTRACT-NARROWED-SCOPE-EXCLUDED-WIDTH-ACCEPTED`:
//!   Condition: for a parent-admitted endpoint of `params.declaration.draw_bounds()` lying outside `narrowed_scope.allowed_draw_bounds()`, `call_entropy` over `narrowed_member` unexpectedly resolves to `Ok(output)`.
//!   Decision: captures `output_forms = output.output_forms()`, drops `output` immediately so zero secret bytes enter the error, and refuses widened least-authority draw execution.
//!   Dependency: `call_entropy` and `EntropyOutput::output_forms`.
//!   Outcome: returns `EntropyPortContractFuture` resolving to `Err(EntropyPortContractErrorReturn::NarrowedScopeOutOfScopeAccepted { excluded_draw_byte_length, allowed_bounds: narrowed_scope.allowed_draw_bounds(), output_forms })`.
//! - `BRANCH-PORT-CONTRACT-UNEXPECTED-NARROWED-SCOPE-REFUSAL`:
//!   Condition: for a parent-admitted endpoint excluded by `narrowed_scope.allowed_draw_bounds()`, `call_entropy` over `narrowed_member` resolves to `Err(error)` whose `disposition()` differs from `EntropyDisposition::ValueRefusal` or whose `refusal_detail()` differs from `Some(&EntropyRefusalDetail::ReceiptFormRefusal { expected_slot: EntropySlot::Request })`.
//!   Decision: rejects non-conformant narrowed-scope receipt refusal and carries `error` intact.
//!   Dependency: `call_entropy`, `EntropyError::disposition`, and `EntropyError::refusal_detail`.
//!   Outcome: returns `EntropyPortContractFuture` resolving to `Err(EntropyPortContractErrorReturn::UnexpectedNarrowedScopeRefusal { excluded_draw_byte_length, allowed_bounds: narrowed_scope.allowed_draw_bounds(), error })`.
//! - `BRANCH-PORT-CONTRACT-FAULT-MEMBER-BOUNDARY-ACCEPTED`:
//!   Condition: under `EntropyPortFaultContractMode::VerifyPreEffectMemberFault` with `deps.pre_effect_fault_member` equal to `Some(fault_member)`, invoking `call_entropy` over `fault_member` with `EntropyPlanParams { draw_byte_length: 0 }` paired with a valid `EntropyRequestProduct` at `min_draw_byte_length` unexpectedly resolves to `Ok(output)`.
//!   Decision: captures `output_forms = output.output_forms()`, drops `output` immediately to zeroize secret bytes, and refuses missing pre-draw receipt acceptance checking on the faulted member.
//!   Dependency: `call_entropy` and `EntropyOutput::output_forms`.
//!   Outcome: returns `EntropyPortContractFuture` resolving to `Err(EntropyPortContractErrorReturn::FaultMemberBoundaryAccepted { request_form, output_forms })`.
//! - `BRANCH-PORT-CONTRACT-UNEXPECTED-FAULT-MEMBER-BOUNDARY-ERROR`:
//!   Condition: under `EntropyPortFaultContractMode::VerifyPreEffectMemberFault`, invoking `call_entropy` over `fault_member` with `EntropyPlanParams { draw_byte_length: 0 }` resolves to `Err(error)` whose `disposition()` differs from `EntropyDisposition::ValueRefusal` or whose `refusal_detail()` differs from `Some(&EntropyRefusalDetail::ReceiptFormRefusal { expected_slot: EntropySlot::Request })`.
//!   Decision: rejects out-of-order fault surfacing ahead of receipt slot-form acceptance and carries `error` intact.
//!   Dependency: `call_entropy`, `EntropyError::disposition`, and `EntropyError::refusal_detail`.
//!   Outcome: returns `EntropyPortContractFuture` resolving to `Err(EntropyPortContractErrorReturn::UnexpectedFaultMemberBoundaryError { request_form, error })`.
//! - `BRANCH-PORT-CONTRACT-PRE-EFFECT-FAULT-UNEXPECTED-SUCCESS`:
//!   Condition: under `EntropyPortFaultContractMode::VerifyPreEffectMemberFault`, invoking `call_entropy` over `fault_member` with matching accepted `EntropyPlanParams` and `EntropyRequestProduct` at `min_draw_byte_length` unexpectedly resolves to `Ok(output)`.
//!   Decision: captures `output_forms = output.output_forms()`, drops `output` immediately so zero secret bytes enter the error, and refuses silent swallowing of the outer-edge pre-effect failure.
//!   Dependency: `call_entropy` and `EntropyOutput::output_forms`.
//!   Outcome: returns `EntropyPortContractFuture` resolving to `Err(EntropyPortContractErrorReturn::PreEffectFaultUnexpectedlySucceeded { request_form, output_forms })`.
//! - `BRANCH-PORT-CONTRACT-UNEXPECTED-PRE-EFFECT-FAULT-ERROR`:
//!   Condition: under `EntropyPortFaultContractMode::VerifyPreEffectMemberFault`, invoking `call_entropy` over `fault_member` on an accepted request resolves to `Err(error)`, and `error.disposition() != EntropyDisposition::PreEffectFailure`, `!error.disposition().is_pre_effect()`, `error.cause_kind() != EntropyCauseKind::MemberSource`, `!error.has_member_source()`, `error.refusal_detail().is_some()`, `error.member_source().is_none()`, or `std::error::Error::source(&error).is_none()`.
//!   Decision: rejects non-`PreEffectFailure` classification or missing opaque member-source preservation and carries `error` intact.
//!   Dependency: `call_entropy`, `EntropyError::disposition`, `EntropyDisposition::is_pre_effect`, `EntropyError::cause_kind`, `EntropyError::has_member_source`, `EntropyError::refusal_detail`, `EntropyError::member_source`, and `std::error::Error::source`.
//!   Outcome: returns `EntropyPortContractFuture` resolving to `Err(EntropyPortContractErrorReturn::UnexpectedPreEffectFaultError { request_form, error })`.
//! - `BRANCH-PORT-CONTRACT-COUNTER-OVERFLOW`:
//!   Condition: checked arithmetic (`usize::checked_add`, `usize::checked_sub`, or `usize::checked_mul`) over window sizing or verified-check counters returns `None`.
//!   Decision: overwrites any temporary window buffer with `0_u8` in place and aborts fail-closed without silent wrapping.
//!   Dependency: `usize::checked_add`, `usize::checked_sub`, and `usize::checked_mul`.
//!   Outcome: returns `EntropyPortContractFuture` resolving to `Err(EntropyPortContractErrorReturn::SampleCounterOverflow)`.
//! - `BRANCH-PORT-CONTRACT-ALL-CHECKS-VERIFIED`:
//!   Condition: pre-flight collaborator alignment, empty-map unselected-identifier refusal, optional lockstep seeded replay parity, `run_entropy_producer_contract`, `run_entropy_consumer_contract`, child-key draw, `SecretCustodyClass::MemoryOnly` persistence refusal (`SecretWrapper::expose_for_custody`), `EntropyDrawProduct::keyed_digest`, `InputFingerprint::from_secret_wrapper`, `128+`-bit consecutive non-repetition windows, optional narrowed `EntropyHandleScope` least-authority enforcement, and optional outer-edge `PreEffectFailure` opaque member-source preservation all succeed.
//!   Decision: overwrites temporary window buffers with `0_u8`, drops every `EntropyDrawView` and `EntropyOutput` so secret bytes zeroize on completion, and returns the checked verification tallies.
//!   Dependency: `call_entropy`, `run_entropy_producer_contract`, `run_entropy_consumer_contract`, `StageIdempotencyKey::derive_child`, `EntropyDrawProduct::decode_receipt`, `SecretWrapper::expose_for_custody`, `EntropyDrawProduct::keyed_digest`, `InputFingerprint::from_secret_wrapper`, `subtle::ConstantTimeEq::ct_eq`, and `usize::checked_add`.
//!   Outcome: returns `EntropyPortContractFuture` resolving to `Ok(EntropyPortContractSuccessReturn { verified_producer_sample_count, verified_consumer_accepted_count, verified_consumer_boundary_refusal_count, verified_consumer_malformed_refusal_count, verified_non_repetition_window_draws, verified_narrowed_scope_checks, verified_pre_effect_fault_checks, verified_replay_parity_draws })`.
//!
//! Branches (`EntropyPortContractErrorReturn::fmt` for `std::fmt::Display` and `EntropyPortContractErrorReturn::source` for `std::error::Error`):
//! - `BRANCH-PORT-CONTRACT-ERROR-DISPLAY-SECRET-FREE`:
//!   Condition: any `EntropyPortContractErrorReturn` variant formatted via `std::fmt::Display`.
//!   Decision: exhaustive `match` formats non-secret sample counts, draw widths, `EntropyIdentifier::name`, `EntropyDrawBounds`, form descriptors, and carried `EntropyDeclarationError`, `EntropyError`, `EntropyProducerContractErrorReturn`, `EntropyConsumerContractErrorReturn`, `IdempotencyPrimitiveError`, or `SecretWrapperError` diagnostics without emitting raw secret bytes.
//!   Dependency: `EntropyIdentifier::name`, `EntropyRequestFormDescriptor::fmt`, `EntropyDrawFormDescriptor::fmt`, `SecretFormDescriptor::fmt`, `EntropyDeclarationError::fmt`, `EntropyError::fmt`, `EntropyProducerContractErrorReturn::fmt`, `EntropyConsumerContractErrorReturn::fmt`, `IdempotencyPrimitiveError::fmt`, `SecretWrapperError::fmt`, and `std::fmt::Formatter::write_fmt`.
//!   Outcome: writes a secret-free diagnostic message and returns `std::fmt::Result`.
//! - `BRANCH-PORT-CONTRACT-ERROR-SOURCE-DELEGATE`:
//!   Condition: `std::error::Error::source` called on `InvalidNarrowedHandleScope(inner)`, `UnexpectedUnselectedDispatchError { error, .. }`, `ReplayPeerCall { error, .. }`, `ProducerContract(inner)`, `ConsumerContract(inner)`, `ProbeFixtureEncoding(inner)`, `ChildKeyDerivation(inner)`, `ActiveMemberProbeCall { error, .. }`, `ActiveMemberReceiptDecode { error, .. }`, `UnexpectedMemoryOnlyCustodyError { error, .. }`, `DrawKeyedDigest(inner)`, `DrawInputFingerprint(inner)`, `NarrowedScopeInBoundsCall { error, .. }`, `NarrowedScopeInBoundsReceiptDecode { error, .. }`, `UnexpectedNarrowedScopeRefusal { error, .. }`, `UnexpectedFaultMemberBoundaryError { error, .. }`, or `UnexpectedPreEffectFaultError { error, .. }`.
//!   Decision: exhaustive `match` borrows the carried `std::error::Error` source as `&(dyn std::error::Error + 'static)` via implicit unsized coercion without `as` casts.
//!   Dependency: none.
//!   Outcome: returns `Some(&(dyn std::error::Error + 'static))`.
//! - `BRANCH-PORT-CONTRACT-ERROR-SOURCE-LOCAL`:
//!   Condition: `std::error::Error::source` called on `InteriorSampleCountExceedsMaximum`, `NarrowedScopeDoesNotRestrictDeclaration`, `MissingNarrowedScopeMember`, `UnexpectedNarrowedScopeMember`, `MissingReplayPeerMember`, `UnexpectedReplayPeerForLiveMode`, `AliasedReplayPeerHandle`, `MissingPreEffectFaultMember`, `UnexpectedFaultMemberWhenOmitted`, `UnselectedDispatchAccepted`, `ReplayPeerOutputMismatch`, `MemoryOnlyCustodyUnexpectedlyAdmitted`, `RepeatedConsecutiveDrawWindow`, `NarrowedScopeOutOfScopeAccepted`, `FaultMemberBoundaryAccepted`, `PreEffectFaultUnexpectedlySucceeded`, or `SampleCounterOverflow`.
//!   Decision: exhaustive `match` identifies no lower `std::error::Error` cause.
//!   Dependency: none.
//!   Outcome: returns `None`.
//!
//! Branches (canonical closed-set ordering across `EntropySubstituteFaultKind`, `EntropySubstituteInitialState`, `EntropySubstituteFaultDirective`, `EntropySubstituteActiveMode`, `EntropyPortDeterminismMode`, and `EntropyPortFaultContractMode`):
//! - `BRANCH-CLOSED-SET-ORDER`:
//!   Condition: closed-set members of `EntropySubstituteFaultKind`, `EntropySubstituteInitialState`, `EntropySubstituteFaultDirective`, `EntropySubstituteActiveMode`, `EntropyPortDeterminismMode`, or `EntropyPortFaultContractMode` are compared via `PartialOrd`/`Ord` or collected into `BTreeSet`.
//!   Decision: derived `Ord` orders every closed set strictly in ascending declaration order matching its `ALL` slice or parameterized tuple.
//!   Dependency: none.
//!   Outcome: `ALL` and ascending variant sequences are strictly ascending under `Ord` and collecting reversed sequences into `BTreeSet` reproduces canonical order.

mod interface;
mod interface_contract;
#[cfg(any(test, feature = "test-support"))]
mod mock;
mod port_contract;
mod port_contract_checks;
mod port_contract_error;
mod port_contract_probes;
mod substitute;
mod substitute_invoke;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_port_contract;
#[cfg(test)]
mod test_port_contract_dispatch;
#[cfg(test)]
mod test_port_contract_error;
#[cfg(test)]
mod test_port_contract_probes;
#[cfg(test)]
mod test_port_contract_scope_and_faults;
#[cfg(test)]
mod test_substitute_error;
#[cfg(test)]
mod test_substitute_faults;
#[cfg(test)]
mod test_substitute_invoke;

pub use self::interface::{
    DEFAULT_ENTROPY_SUBSTITUTE_SEED, DEFAULT_NON_REPETITION_PROBE_BYTE_LENGTH,
    ENTROPY_PORT_CONTRACT_CHILD_LABEL, ENTROPY_PORT_CONTRACT_FINGERPRINT_CUSTOMIZATION,
    ENTROPY_PORT_CONTRACT_FINGERPRINT_KEY, ENTROPY_SUBSTITUTE_STREAM_CUSTOMIZATION,
    ENTROPY_SUBSTITUTE_STREAM_KEY_PREFIX, EntropyPortContractDeps, EntropyPortContractErrorReturn,
    EntropyPortContractFn, EntropyPortContractFuture, EntropyPortContractParams,
    EntropyPortContractPayload, EntropyPortContractReturn, EntropyPortContractSuccessReturn,
    EntropyPortDeterminismMode, EntropyPortFaultContractMode, EntropyPortSubstitute,
    EntropyPortSubstituteConstructorParams, EntropyPortSubstituteReturn,
    EntropySubstituteActiveMode, EntropySubstituteCallRecord, EntropySubstituteControlReturn,
    EntropySubstituteError, EntropySubstituteFaultDirective, EntropySubstituteFaultKind,
    EntropySubstituteInitialState, EntropySubstituteMemberError, EntropySubstituteRecordedOutcome,
    EntropySubstituteSnapshot, EntropySubstituteSnapshotReturn,
    MAX_ENTROPY_SUBSTITUTE_RECORDED_CALLS, MIN_NON_REPETITION_WINDOW_BYTE_LENGTH,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock::{
    EntropyPortContractDepsOverrides, EntropyPortContractParamsOverrides,
    EntropyPortContractPayloadOverrides, EntropyPortContractSuccessReturnOverrides,
    EntropyPortSubstituteConstructorParamsOverrides, EntropySubstituteCallRecordOverrides,
    EntropySubstituteSnapshotOverrides, build_entropy_port_contract_deps,
    build_entropy_port_contract_params, build_entropy_port_contract_payload,
    build_entropy_port_contract_success_return, build_entropy_port_substitute,
    build_entropy_port_substitute_constructor_params, build_entropy_substitute_call_record,
    build_entropy_substitute_snapshot, mock_run_entropy_port_contract,
};
pub use self::port_contract::run_entropy_port_contract;
