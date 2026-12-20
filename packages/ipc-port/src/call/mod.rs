//! Single `ipc-port` family call entrypoint (`call_ipc`) plus `test-support` reusable producer-contract and consumer-contract test runners over [`crate::declaration`], [`crate::error`], [`crate::port`], [`crate::acceptance`], [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`boundary_wrappers::idempotency_primitives`], and [`protocol_products::deployment_identity`].
//!
//! This folder sits directly above [`crate::declaration`], [`crate::error`], [`crate::port`], and [`crate::acceptance`] with zero concrete, adapter, or ambient OS transport dependencies and provides the sole family entrypoint into `ipc-port` so composition roots, plan stages, and local daemon or control shells invoke `Arc<dyn IIpcPort>` members keyed by `IpcIdentifier` without naming `adapter-ipc-unix-socket` or `adapter-ipc-named-pipe`.
//! Rationale (non-irreversible fresh invocation envelope): because `ipc-port` performs zero irreversible side effects (`performs_irreversible_effect == false` on `IpcMemberDeclaration`, with zero `reconcile` surface), `IpcCallPayload` carries a fresh move-only `IpcInput` on every call rather than a durable-store `ResumeByKey` arm, making invalid resume states unrepresentable while pairing mutating requests with `StageIdempotencyKey`, `InputFingerprint`, and caller-supplied `observed_at_unix_millis` (`>= MIN_ISSUED_AT_UNIX_MILLIS`) from [`boundary_wrappers::idempotency_primitives`] and returning unconsumed `IpcControlPrincipalProduct` (wrapping optional memory-only `VerificationSecret` material from [`boundary_wrappers::secret_wrapper`]) and `SingleUsePresenceNonce` (wrapping `PresenceConfirmationNonce` material from [`boundary_wrappers::single_use_wrapper`]) intact by move inside `IpcError` on every pre-effect refusal.
//! Rationale (acyclic contract-runner placement): placing the reusable `#[cfg(any(test, feature = "test-support"))]` producer-contract and consumer-contract runners in `ipc-port/call` without depending on `ipc-port/port_substitute` keeps the intra-package dependency graph (`declaration -> {error, acceptance} -> port -> call -> port_substitute`) strictly acyclic while letting `ipc-port/port_substitute`, `adapter-ipc-unix-socket`, and `adapter-ipc-named-pipe` prove output conformance, bounded descriptor refusals, `PrincipalId` / `PrincipalIdFormDescriptor` alignment from [`protocol_products::deployment_identity`], and move-only input recovery through `call_ipc` and `accept_ipc_forms`.
//!
//! Requirements:
//! - `XA-01`
//! - `XA-02`
//! - `XA-09`
//!
//! Architectural surface and owned types:
//! - Production collaborator, parameter, and move-only execution-payload records (`interface.rs`, re-exported at `ipc_port::call` with zero package-root `pub use` in `lib.rs` and zero `Default` implementations on production types):
//!   - `pub type SharedIpcPort = Arc<dyn IIpcPort>;` and `pub type IpcPortMemberMap = BTreeMap<IpcIdentifier, SharedIpcPort>;`, naming the dynamically dispatchable port handle from [`crate::port`] and its totally ordered member map keyed by `IpcIdentifier` (`UnixSocket`, `NamedPipe`) from [`crate::declaration`] so signatures and struct fields contain zero inline nested generics.
//!   - `IpcCallDeps { pub members: IpcPortMemberMap }` (`Clone`, `Send + Sync + 'static`, manual `std::fmt::Debug`), holding only the constructed `SharedIpcPort` members `call_ipc` dispatches across so collaborator lookup and diagnostic key rendering are deterministic across runs without `HashMap` or a `Debug` bound on `dyn IIpcPort`.
//!   - `IpcCallParams { pub identifier: IpcIdentifier, pub port_params: IpcPortParams }` (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, `Send + Sync + 'static`), pairing the plan-selected `IpcIdentifier` with the stage's admitted `IpcPortParams` (`plan_params`, `authority_binding`, `accepted_inbound_frame_forms`, and `emitted_outbound_frame_forms`) from [`crate::port`].
//!   - `IpcCallPayload { pub idempotency_key: StageIdempotencyKey, pub input_fingerprint: InputFingerprint, pub observed_at_unix_millis: u64, pub input: IpcInput }` (move-only `!Clone`, `!Copy`, `Send + Sync + 'static`, zero `Arc` or `Rc`, derived form-descriptor-only `Debug`, and `#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]`), pairing `StageIdempotencyKey`, `InputFingerprint`, and caller-supplied `observed_at_unix_millis` (`>= MIN_ISSUED_AT_UNIX_MILLIS`) from [`boundary_wrappers::idempotency_primitives`] with move-only `IpcInput` from [`crate::port`] and exposing consuming conversion `into_port_payload(self) -> IpcPortPayload`.
//! - Direct family call return alias, function-pointer signature alias, and sole family entrypoint (`interface.rs` and `mod.rs`):
//!   - `pub type IpcCallReturn = Result<IpcOutput, IpcError>;`, returning `IpcOutput` from [`crate::port`] or `IpcError` from [`crate::error`] directly with zero per-function return wrapper.
//!   - `pub type CallIpcFn = for<'a> fn(&'a IpcCallDeps, IpcCallParams, IpcCallPayload) -> IpcCallFuture<'a>;`, naming `IpcCallFuture` from [`crate::port`] with zero inline nested `Result` or `Future` composition.
//!   - `pub fn call_ipc<'a>(deps: &'a IpcCallDeps, params: IpcCallParams, payload: IpcCallPayload) -> IpcCallFuture<'a>`, resolving member selection in `deps.members`, enforcing `payload.observed_at_unix_millis >= MIN_ISSUED_AT_UNIX_MILLIS` before crossing any adapter boundary, cloning the selected `SharedIpcPort` (`Arc::clone`) prior to `.await` so zero map borrow, lock guard, or borrowed cell spans a suspension point, and delegating to `IIpcPort::invoke`.
//!     Attaches a direct workspace `tracing` span via `tracing::Instrument::instrument` (holding zero non-`Send` `Entered` span guard across `.await`) carrying the run key (`correlation_id`), stage identifier (`stage_identity_digest` and `idempotency_scope`), `member_id`, `endpoint_label`, `issued_at_unix_millis`, `request_deadline_millis`, and input slot form descriptors.
//!     Every outcome emits a secret-free structured completion or refusal event in that span carrying deterministic `duration_millis` computed from caller-supplied timestamps (`payload.observed_at_unix_millis.saturating_sub(payload.idempotency_key.issued_at_unix_millis())`, or `0_u64` when `observed_at_unix_millis < MIN_ISSUED_AT_UNIX_MILLIS`, with zero `std::time::Instant` or `std::time::SystemTime` ambient OS clock reads), outcome form descriptors or `IpcDisposition`, refusal detail rendered as identifiers and form descriptors (or `"member_source"` when opaque), `IpcFailedCapability`, `IpcRecoveryAction`, optional `IpcSupplyChainThreatKind`, any reached bound or elapsed deadline setting, and form-descriptor-only unconsumed-input metadata.
//! - `#[cfg(any(test, feature = "test-support"))]` owned-object builders and standalone function mocks in `mock.rs` (re-exported behind `#[cfg(any(test, feature = "test-support"))]` at `ipc_port::call`, with zero enum builders, zero `Default` bounds on generic parameters, zero mock variants in `IpcIdentifier`, and zero stateless stub `IIpcPort` implementations):
//!   - `IpcCallDepsOverrides` (`pub members: Option<IpcPortMemberMap>`, `#[derive(Default)]`) and `build_ipc_call_deps(overrides: IpcCallDepsOverrides) -> IpcCallDeps` (defaulting `members` to `BTreeMap::new()` when `None` so callers supply `IIpcPort` substitutes or test members explicitly without manufacturing a stateless stub).
//!   - `IpcCallParamsOverrides` (`pub identifier: Option<IpcIdentifier>`, `pub port_params: Option<IpcPortParams>`, `#[derive(Default)]`) and `build_ipc_call_params(overrides: IpcCallParamsOverrides) -> IpcCallParams` (defaulting `identifier` to `IpcIdentifier::UnixSocket` and `port_params` to `build_ipc_port_params(IpcPortParamsOverrides::default())` from [`crate::port`]).
//!   - `IpcCallPayloadOverrides` (`pub idempotency_key: Option<StageIdempotencyKey>`, `pub input_fingerprint: Option<InputFingerprint>`, `pub observed_at_unix_millis: Option<u64>`, `pub input: Option<IpcInput>`, `#[derive(Default)]`) and `build_ipc_call_payload(overrides: IpcCallPayloadOverrides) -> IpcCallPayload` (composing consistent `StageIdempotencyKey`, `IpcInput`, matching `InputFingerprint`, and `observed_at_unix_millis >= MIN_ISSUED_AT_UNIX_MILLIS` defaults from [`crate::port`] and [`boundary_wrappers::idempotency_primitives`]).
//!   - `pub fn mock_call_ipc<'a>(_deps: &'a IpcCallDeps, _params: IpcCallParams, _payload: IpcCallPayload) -> IpcCallFuture<'a>`, implementing `CallIpcFn` with identical signature, zero extra parameters, zero configuration wrappers, and zero call-recording state, returning a ready `IpcCallFuture` resolving to `Ok(build_ipc_output(IpcOutputOverrides::default()))`.
//! - `#[cfg(any(test, feature = "test-support"))]` reusable producer-contract and consumer-contract test-runner types, aliases (`interface.rs`), builders, function mocks, and `Send`-future entrypoints (`mock.rs`, re-exported behind `#[cfg(any(test, feature = "test-support"))]` at `ipc_port::call`):
//!   - `pub const DEFAULT_CONTRACT_SAMPLES_PER_FORM: usize = 4;` and `pub type IpcControlAuthTokenMap = BTreeMap<SecretFormDescriptor, SecretWrapper>;`, naming the default per-form sample count and ordered `VerificationSecret` control-token fixture map with zero inline nested generics.
//!   - `IpcContractRunnerParams { pub declaration: IpcMemberDeclaration, pub seed: u64, pub sample_count_per_form: usize }` (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, `Send + Sync + 'static`) with `IpcContractRunnerParamsOverrides` and `build_ipc_contract_runner_params` (defaulting `sample_count_per_form` to `DEFAULT_CONTRACT_SAMPLES_PER_FORM`).
//!   - `IpcContractFixturePayload { pub installing_evm_principal: PrincipalId, pub installing_pq_principal: PrincipalId, pub control_auth_tokens: IpcControlAuthTokenMap, pub fingerprint_digest_key: SecretWrapper, pub observed_at_unix_millis: u64 }` (`Clone`, form-descriptor-only `Debug`, `PartialEq`, `Eq`, `Send + Sync + 'static`), pairing `Base` (`EvmBytes20`) and `Chain_PQ` (`ProtocolBytes64`) `PrincipalId` fixtures from [`protocol_products::deployment_identity`], memory-only `VerificationSecret` `SecretWrapper` token and `KMAC256` digest-key fixtures from [`boundary_wrappers::secret_wrapper`], and deterministic `observed_at_unix_millis` (`>= MIN_ISSUED_AT_UNIX_MILLIS`) from [`boundary_wrappers::idempotency_primitives`].
//!     Accompanied by `IpcContractFixturePayloadOverrides` (`pub installing_evm_principal: Option<PrincipalId>`, `pub installing_pq_principal: Option<PrincipalId>`, `pub control_auth_tokens: Option<IpcControlAuthTokenMap>`, `pub fingerprint_digest_key: Option<SecretWrapper>`, `pub observed_at_unix_millis: Option<u64>`, `#[derive(Default)]`) and `build_ipc_contract_fixture_payload`.
//!   - `IpcProducerContractReport { pub member_id: IpcIdentifier, pub verified_combinations: usize, pub verified_samples: usize }` and `IpcConsumerContractReport { pub member_id: IpcIdentifier, pub verified_accepted_cases: usize, pub verified_unaccepted_descriptor_refusals: usize, pub verified_bound_checks: usize, pub verified_value_refusals_with_recovery: usize }` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, `Send + Sync + 'static`), with `IpcProducerContractReportOverrides`, `build_ipc_producer_contract_report`, `IpcConsumerContractReportOverrides`, and `build_ipc_consumer_contract_report`.
//!   - Move-only typed contract-violation error `IpcContractViolation` (`!Clone`, `!Copy`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`, zero `Arc` or `Rc`, zero raw secret bytes, zero lossy error strings, zero shared variant prefix or suffix):
//!     - Fixture and wiring checks: `ZeroSampleCount`, `ZeroObservedTimestamp`, `InstallingPrincipalForm { expected_form: PrincipalIdFormDescriptor, actual_form: PrincipalIdFormDescriptor }`, `FingerprintDigestKeyForm { actual_form: SecretFormDescriptor }`, `MissingControlAuthToken { expected_form: SecretFormDescriptor }`, `UnregisteredMember { member_id: IpcIdentifier }`, `NoAcceptedFormCombinations { member_id: IpcIdentifier }`, and `SampleEncoding { member_id: IpcIdentifier, source: IpcDeclarationError }`.
//!     - Acceptance, bound, and dispatch checks: `AcceptanceRefusedValidCombination { member_id: IpcIdentifier, refusal: IpcCompositionRefusal }`, `AcceptanceAdmittedInvalidCombination { member_id: IpcIdentifier }`, `BoundCheck { member_id: IpcIdentifier, domain: IpcDeclarationDomain }`, `CallRejectedAcceptedInput { member_id: IpcIdentifier, source: Box<IpcError> }`, and `CallAdmittedInvalidInput { member_id: IpcIdentifier, operation: IpcOperationIdentifier }`.
//!     - Producer output and `XA-02` presence receipt checks: `OutboundFrameConformance { member_id: IpcIdentifier, expected_form: IpcFrameEnvelopeFormDescriptor, actual_form: IpcFrameEnvelopeFormDescriptor }`, `OutboundReceiptDecode { member_id: IpcIdentifier, source: IpcDeclarationError }`, `OutboundEnvelopeSemantics { member_id: IpcIdentifier, operation: IpcOperationIdentifier }`, `PresenceOutcome { member_id: IpcIdentifier, operation: IpcOperationIdentifier }`, `PresenceReceiptDecode { member_id: IpcIdentifier, source: IpcDeclarationError }`, and `PresenceCommitReceipt { member_id: IpcIdentifier, expected_single_use_form: SingleUseFormDescriptor, actual_single_use_form: SingleUseFormDescriptor, actual_commit_mode: SingleUseCommitMode }`.
//!     - Consumer refusal-disposition and move-only input-recovery checks: `RefusalDisposition { member_id: IpcIdentifier, expected: IpcDisposition, actual: IpcDisposition }`, `MissingRecoveredControlPrincipal { member_id: IpcIdentifier }`, and `MissingRecoveredPresenceNonce { member_id: IpcIdentifier }`.
//!   - Named contract-runner return, `Send`-future, and function-pointer aliases (`interface.rs`) plus async entrypoints and standalone function mocks (`mock.rs`; rationale: returning heap-allocated `Send` futures over `std::future::Future` while materializing `proptest` strategies synchronously inside an inner block that drops every `!Send` strategy, runner, and value-tree handle before `.await` avoids adding an external async runtime dependency to `ipc-port`, lets asynchronous socket and named-pipe adapter test targets `.await` the runners on their own runtime, and lets deterministic in-memory unit tests poll them via `std::task::Waker::noop`):
//!     - `pub type IpcProducerContractReturn = Result<IpcProducerContractReport, IpcContractViolation>;`, `pub type IpcProducerContractFuture<'a> = Pin<Box<dyn Future<Output = IpcProducerContractReturn> + Send + 'a>>;`, `pub type RunIpcProducerContractFn = for<'a> fn(&'a IpcCallDeps, IpcContractRunnerParams, IpcContractFixturePayload) -> IpcProducerContractFuture<'a>;`, `pub fn run_ipc_producer_contract<'a>(deps: &'a IpcCallDeps, params: IpcContractRunnerParams, payload: IpcContractFixturePayload) -> IpcProducerContractFuture<'a>`, and `pub fn mock_run_ipc_producer_contract<'a>(_deps: &'a IpcCallDeps, _params: IpcContractRunnerParams, _payload: IpcContractFixturePayload) -> IpcProducerContractFuture<'a>` (implementing `RunIpcProducerContractFn` with zero extra parameters or call-recording state, returning a ready future resolving to `Ok(build_ipc_producer_contract_report(IpcProducerContractReportOverrides::default()))`).
//!     - `pub type IpcConsumerContractReturn = Result<IpcConsumerContractReport, IpcContractViolation>;`, `pub type IpcConsumerContractFuture<'a> = Pin<Box<dyn Future<Output = IpcConsumerContractReturn> + Send + 'a>>;`, `pub type RunIpcConsumerContractFn = for<'a> fn(&'a IpcCallDeps, IpcContractRunnerParams, IpcContractFixturePayload) -> IpcConsumerContractFuture<'a>;`, `pub fn run_ipc_consumer_contract<'a>(deps: &'a IpcCallDeps, params: IpcContractRunnerParams, payload: IpcContractFixturePayload) -> IpcConsumerContractFuture<'a>`, and `pub fn mock_run_ipc_consumer_contract<'a>(_deps: &'a IpcCallDeps, _params: IpcContractRunnerParams, _payload: IpcContractFixturePayload) -> IpcConsumerContractFuture<'a>` (implementing `RunIpcConsumerContractFn` with zero extra parameters or call-recording state, returning a ready future resolving to `Ok(build_ipc_consumer_contract_report(IpcConsumerContractReportOverrides::default()))`).
//!
//! Branches (`IpcCallParams` and `test-support` contract parameter and report records canonical `Ord` ordering):
//! - `BRANCH-CALL-TYPES-TOTAL-ORDER`: Condition: `IpcCallParams` values (and, under `#[cfg(any(test, feature = "test-support"))]`, `IpcContractRunnerParams`, `IpcProducerContractReport`, and `IpcConsumerContractReport` values) are compared across equal instances and single-field differences and inserted into `BTreeSet`.
//!   Decision: derived `Ord` orders every field deterministically in declared field order (`identifier` then `port_params` on `IpcCallParams`; `declaration`, `seed`, then `sample_count_per_form` on `IpcContractRunnerParams`; `member_id` then count fields in declared order on both contract reports).
//!   Dependency: `Ord::cmp` over [`crate::declaration`] and [`crate::port`].
//!   Outcome: produces deterministic total ordering consistent with `BTreeSet` and `BTreeMap` iteration across runs.
//!
//! Branches (`IpcCallDeps::fmt` for `std::fmt::Debug`):
//! - `BRANCH-CALL-DEPS-DEBUG-MEMBER-KEYS`: Condition: `IpcCallDeps` is formatted through `std::fmt::Debug` with zero, one, or multiple registered `IpcIdentifier` entries in `members`.
//!   Decision: renders struct `"IpcCallDeps"` with `member_ids` projected from `self.members.keys()` in ascending `BTreeMap` `IpcIdentifier` order without requiring `Debug` on `dyn IIpcPort` or inspecting adapter state.
//!   Dependency: `BTreeMap::keys` and `std::fmt::Formatter::debug_struct`.
//!   Outcome: writes deterministic member-identifier diagnostic output and returns `std::fmt::Result`.
//!
//! Branches (`IpcCallPayload::into_port_payload` and form-descriptor-only `std::fmt::Debug`):
//! - `BRANCH-CALL-PAYLOAD-INTO-PORT-PAYLOAD-AND-DEBUG`: Condition: `IpcCallPayload` is consumed by move via `into_port_payload(self)` or formatted via `std::fmt::Debug` (and compared under `#[cfg(any(test, feature = "test-support"))]` `PartialEq`) while carrying `IpcControlPrincipalProduct` (with optional `VerificationSecret` `SecretWrapper`) and optional `SingleUsePresenceNonce` (`SingleUseWrapper`).
//!   Decision: `into_port_payload` moves `idempotency_key`, `input_fingerprint`, `observed_at_unix_millis`, and `input` into `IpcPortPayload` without cloning or consuming single-use custody; `Debug` delegates through `IpcInput` to the form-descriptor-only `Debug` implementations of `IpcControlPrincipalProduct` and `SingleUsePresenceNonce` so raw secret and single-use nonce bytes never appear in diagnostics (`XA-01`, `XA-09`).
//!   Dependency: `IpcInput::fmt` from [`crate::port`].
//!   Outcome: returns `IpcPortPayload` preserving move-only input custody, or writes secret-free form-descriptor-only `Debug` output (and deterministic constant-time equality under test configuration).
//!
//! Branches (`call_ipc`):
//! - `BRANCH-CALL-UNSELECTED-IDENTIFIER`: Condition: `deps.members.get(&params.identifier)` returns `None`.
//!   Decision: refuses dispatch fail-closed without invoking any `IIpcPort` member, computes deterministic `duration_millis` (`payload.observed_at_unix_millis.saturating_sub(payload.idempotency_key.issued_at_unix_millis())` when `payload.observed_at_unix_millis >= MIN_ISSUED_AT_UNIX_MILLIS`, else `0_u64`, with zero ambient OS clock reads), moves `payload.input.caller_principal` and `payload.input.presence_nonce` into `IpcUnconsumedInputs`, constructs `IpcError::from_pre_effect_refusal` (`IpcPreEffectDisposition::ValueRefusal`, `member_id: None`, `IpcLiveRefusalDetail::UnselectedIdentifier { identifier: params.identifier }`), and emits a secret-free structured refusal event inside the `tracing::Instrument::instrument`-attached `call_ipc` span.
//!   Dependency: `BTreeMap::get`, `StageIdempotencyKey::issued_at_unix_millis` from [`boundary_wrappers::idempotency_primitives`], and `IpcError::from_pre_effect_refusal` from [`crate::error`].
//!   Outcome: returns `IpcCallFuture` resolving directly to `Err(IpcError)` (`IpcDisposition::ValueRefusal`, `IpcRefusalDetail::UnselectedIdentifier { identifier: params.identifier }`, `member_id() == None`) carrying unconsumed `Some(caller_principal)` and `presence_nonce` intact by move.
//! - `BRANCH-CALL-ZERO-OBSERVED-TIMESTAMP`: Condition: `deps.members.get(&params.identifier)` returns `Some(_)` and `payload.observed_at_unix_millis < MIN_ISSUED_AT_UNIX_MILLIS` (`0_u64`).
//!   Decision: refuses the uninitialized zero clock observation fail-closed prior to calling `IIpcPort::invoke` (`XA-01`; rationale: `IpcPortPayload` and `SingleUsePresenceNonce` TTL evaluation require a caller-supplied timestamp `>= MIN_ISSUED_AT_UNIX_MILLIS` from [`boundary_wrappers::idempotency_primitives`] rather than reading ambient OS wall clocks), moves `payload.input.caller_principal` and `payload.input.presence_nonce` into `IpcUnconsumedInputs`, constructs `IpcError::from_pre_effect_refusal` (`IpcPreEffectDisposition::ValueRefusal`, `member_id: Some(params.identifier)`, `IpcLiveRefusalDetail::BoundaryDeclaration(IpcDeclarationError::ZeroTimestamp)`), and emits a secret-free structured refusal event carrying `duration_millis = 0_u64` inside the `tracing::Instrument::instrument`-attached `call_ipc` span.
//!   Dependency: `BTreeMap::get`, `MIN_ISSUED_AT_UNIX_MILLIS` from [`boundary_wrappers::idempotency_primitives`], and `IpcError::from_pre_effect_refusal` from [`crate::error`].
//!   Outcome: returns `IpcCallFuture` resolving directly to `Err(IpcError)` (`IpcDisposition::ValueRefusal`, `IpcRefusalDetail::BoundaryDeclaration(IpcDeclarationError::ZeroTimestamp)`, `member_id() == Some(params.identifier)`) carrying unconsumed `Some(caller_principal)` and `presence_nonce` intact by move.
//! - `BRANCH-CALL-MEMBER-REFUSAL-OR-FAILURE-PROPAGATED`: Condition: `deps.members.get(&params.identifier)` returns `Some(member)`, `payload.observed_at_unix_millis >= MIN_ISSUED_AT_UNIX_MILLIS`, and awaiting `member.invoke(params.port_params, payload.into_port_payload())` resolves to `Err(error)` (carrying either a family-level `IpcRefusalDetail` — including `PreParseFrameBoundExceeded`, `InboundQueueSaturated`, `DeadlineExceeded`, `ReceiptFormRefusal`, `OperationNotPermitted`, `InsufficientCallerAuthority`, `ControlPrincipalAuthenticationFailed`, `ControlTokenFormMismatch`, `PrincipalIdentityMismatch`, `PrincipalFormMismatch`, `KeyPayloadMismatch`, `PresenceNonceFormMismatch`, `PresenceConfirmationRequired`, `PresenceConfirmationRejected`, `PresenceConfirmationExpired`, `PresenceBindingMismatch`, `AlreadyClaimedSingleUseOutput`, or `BoundaryDeclaration` — or a uniquely owned opaque `MemberSource`).
//!   Decision: clones `SharedIpcPort` (`Arc::clone`) before `.await` so zero borrow of `deps.members` or non-`Send` span guard spans suspension, instruments execution via `tracing::Instrument::instrument`, emits a secret-free structured refusal event recording deterministic caller-timestamp `duration_millis` (`observed_at_unix_millis.saturating_sub(issued_at_unix_millis)`), `error.disposition().name()`, refusal detail rendered as identifiers and form descriptors (or `"member_source"` when `error.refusal_detail()` is `None`), `error.failed_capability().name()`, `error.recovery_action().name()`, optional `error.countered_threat()`, any reached bound or elapsed deadline setting from `error.refusal_detail()`, and form-descriptor-only unconsumed-input metadata, and surfaces `error` unchanged (`XA-01`, `XA-02`, `XA-09`).
//!   Dependency: `BTreeMap::get`, `Arc::clone`, `StageIdempotencyKey::issued_at_unix_millis` from [`boundary_wrappers::idempotency_primitives`], `IpcCallPayload::into_port_payload`, and `IIpcPort::invoke` from [`crate::port`].
//!   Outcome: returns `IpcCallFuture` resolving directly to `Err(error)` unchanged, preserving reference-based `error.downcast_member_source::<E>()` recovery and move-only `error.into_unconsumed_inputs()` recovery.
//! - `BRANCH-CALL-MEMBER-SUCCESS-NON-PRESENCE`: Condition: `deps.members.get(&params.identifier)` returns `Some(member)`, `payload.observed_at_unix_millis >= MIN_ISSUED_AT_UNIX_MILLIS`, and awaiting `member.invoke(params.port_params, payload.into_port_payload())` resolves to `Ok(output)` with `output.presence_outcome == IpcPresenceConfirmationOutcome::NotRequired`.
//!   Decision: clones `SharedIpcPort` (`Arc::clone`) before `.await`, awaits `IIpcPort::invoke` inside the `tracing::Instrument::instrument`-attached `call_ipc` span, emits a secret-free structured completion event carrying deterministic caller-timestamp `duration_millis` (`observed_at_unix_millis.saturating_sub(issued_at_unix_millis)`), `output.outbound_frame.form_descriptor().name()`, and `presence_confirmed == false`, and returns `output` directly with zero per-function return wrapper (`XA-01`, `XA-02`, `XA-09`).
//!   Dependency: `BTreeMap::get`, `Arc::clone`, `StageIdempotencyKey::issued_at_unix_millis` from [`boundary_wrappers::idempotency_primitives`], `IpcCallPayload::into_port_payload`, and `IIpcPort::invoke` from [`crate::port`].
//!   Outcome: returns `IpcCallFuture` resolving directly to `Ok(IpcOutput)` with `presence_outcome == IpcPresenceConfirmationOutcome::NotRequired`.
//! - `BRANCH-CALL-MEMBER-SUCCESS-CONFIRMED-PRESENCE`: Condition: `deps.members.get(&params.identifier)` returns `Some(member)`, `payload.observed_at_unix_millis >= MIN_ISSUED_AT_UNIX_MILLIS`, and awaiting `member.invoke(params.port_params, payload.into_port_payload())` resolves to `Ok(output)` with `output.presence_outcome == IpcPresenceConfirmationOutcome::Confirmed(confirmed)` (pairing `IpcPresenceReceiptProduct` and `SingleUseCommitReceipt` under `SingleUseCommitMode::OutputEmission` for an interactive `XA-02` local-presence operation).
//!   Decision: clones `SharedIpcPort` (`Arc::clone`) before `.await`, awaits `IIpcPort::invoke` inside the `tracing::Instrument::instrument`-attached `call_ipc` span, emits a secret-free structured completion event carrying deterministic caller-timestamp `duration_millis` (`observed_at_unix_millis.saturating_sub(issued_at_unix_millis)`), `output.outbound_frame.form_descriptor().name()`, `confirmed.presence_receipt.form_descriptor().name()`, `confirmed.commit_receipt.commit_mode.name()`, and `presence_confirmed == true`, and returns `output` directly (`XA-02`, `XA-09`).
//!   Dependency: `BTreeMap::get`, `Arc::clone`, `StageIdempotencyKey::issued_at_unix_millis` from [`boundary_wrappers::idempotency_primitives`], `IpcCallPayload::into_port_payload`, and `IIpcPort::invoke` from [`crate::port`].
//!   Outcome: returns `IpcCallFuture` resolving directly to `Ok(IpcOutput)` with `presence_outcome == IpcPresenceConfirmationOutcome::Confirmed(confirmed)`.
//!
//! Branches (`IpcContractFixturePayload` form-descriptor-only `std::fmt::Debug` under `#[cfg(any(test, feature = "test-support"))]`):
//! - `BRANCH-CONTRACT-FIXTURE-PAYLOAD-SECRET-FREE-DEBUG`: Condition: `IpcContractFixturePayload` is formatted via `std::fmt::Debug` (and compared via `PartialEq`) while holding `VerificationSecret` `SecretWrapper` entries in `control_auth_tokens` and `fingerprint_digest_key`.
//!   Decision: delegates `SecretWrapper` formatting to [`boundary_wrappers::secret_wrapper`]'s form-descriptor-only `std::fmt::Debug` implementation (and constant-time `PartialEq` under test configuration) so raw `VerificationSecret` token bytes and `KMAC256` digest-key bytes never appear in diagnostic output (`XA-01`, `XA-09`).
//!   Dependency: `SecretWrapper::fmt` and test-configuration `SecretWrapper::eq` from [`boundary_wrappers::secret_wrapper`].
//!   Outcome: writes secret-free diagnostic output and returns `std::fmt::Result` (or deterministic constant-time equality `bool`).
//!
//! Branches (`run_ipc_producer_contract` under `#[cfg(any(test, feature = "test-support"))]`):
//! - `BRANCH-PRODUCER-CONTRACT-INVALID-FIXTURE`: Condition: `params.sample_count_per_form == 0` (`ZeroSampleCount`), `payload.observed_at_unix_millis < MIN_ISSUED_AT_UNIX_MILLIS` (`ZeroObservedTimestamp`), `payload.installing_evm_principal.form_descriptor() != PrincipalIdFormDescriptor::EvmBytes20` or `payload.installing_pq_principal.form_descriptor() != PrincipalIdFormDescriptor::ProtocolBytes64` (`InstallingPrincipalForm`), `payload.fingerprint_digest_key.form_descriptor().material_kind() != SecretMaterialKind::VerificationSecret` (`FingerprintDigestKeyForm`), any `ControlPrincipalTokenFile` `SecretFormDescriptor` declared in `params.declaration.accepted_principal_forms()` is absent or mismatched in `payload.control_auth_tokens` (`MissingControlAuthToken`),
//!   `!deps.members.contains_key(&params.declaration.member_id())` (`UnregisteredMember`), `params.declaration` yields zero accepted input combinations (`NoAcceptedFormCombinations`), or synchronously materializing and fingerprinting sample plan parameters or boundary products under `payload` returns `Err(source)` (`IpcDeclarationError`, yielding `SampleEncoding`).
//!   Decision: validates runner parameters, fixture principals and `VerificationSecret` wrappers, target member registration in `deps.members`, non-empty accepted combination enumeration, and synchronous `proptest` sample encoding/fingerprinting (dropping all `!Send` strategy and runner handles before `.await`) fail-closed without panicking.
//!   Dependency: `PrincipalId::form_descriptor` from [`protocol_products::deployment_identity`], `SecretWrapper::form_descriptor` and `SecretFormDescriptor::material_kind` from [`boundary_wrappers::secret_wrapper`], `IpcMemberDeclaration::member_id`, `IpcMemberDeclaration::accepted_principal_forms`, sample product encoders, and `IpcFrameEnvelopeProduct::input_fingerprint` from [`crate::declaration`], and `BTreeMap::contains_key`.
//!   Outcome: returns `IpcProducerContractFuture` resolving directly to the exact `Err(IpcContractViolation)` fixture, wiring, or `SampleEncoding` variant.
//! - `BRANCH-PRODUCER-CONTRACT-OUTPUT-CONFORMANCE-VIOLATION`: Condition: fixture validation passes and, for any accepted input form combination and multi-sample instance synchronously materialized from [`crate::declaration`]'s seeded form builders under `params.seed`, `accept_ipc_forms` returns `Err(refusal)` (`AcceptanceRefusedValidCombination`), `call_ipc` returns `Err(error)` (`CallRejectedAcceptedInput`), or `output.outbound_frame.form_descriptor() != accepted_forms.emitted_outbound_frame_form` (`OutboundFrameConformance`);
//!   or `output.outbound_frame.decode_receipt` fails or exceeds `accepted_forms.accepted_frame_bound` (`OutboundReceiptDecode`), decoded outbound `direction`, `operation`, `correlation_id`, or `idempotency_key` disagrees with the request (`OutboundEnvelopeSemantics`), `output.presence_outcome` disagrees with `accepted_forms.accepted_presence_receipt_form` (`PresenceOutcome`), `confirmed.presence_receipt.decode_receipt` fails or disagrees with `operation` / `correlation_id` / `principal` / `confirmation_surface` / `nonce_digest` / `observed_at_unix_millis` / `consent_trace_recorded` (`PresenceReceiptDecode` or `PresenceOutcome`), or `confirmed.commit_receipt` disagrees with `accepted_forms.accepted_presence_nonce_single_use_form` or `SingleUseCommitMode::OutputEmission` (`PresenceCommitReceipt`).
//!   Decision: materializes seeded cases synchronously before `.await`, computes `IpcAcceptedForms` via `accept_ipc_forms`, invokes `call_ipc`, and validates every emitted `IpcOutput` against [`crate::declaration`]'s receipt-decoder conformance checks (`IpcFrameEnvelopeProduct::decode_receipt` and `IpcPresenceReceiptProduct::decode_receipt`) and [`boundary_wrappers::single_use_wrapper`]'s `SingleUseCommitReceipt` invariants, halting at the offending output (`XA-01`, `XA-02`, `XA-09`).
//!   Dependency: `accept_ipc_forms` from [`crate::acceptance`], seeded form builders, `IpcFrameEnvelopeProduct::decode_receipt`, `IpcPresenceReceiptProduct::decode_receipt`, and `SingleUsePresenceNonce::keyed_digest` from [`crate::declaration`], `SingleUseCommitReceipt` fields (`form_descriptor`, `commit_mode`) from [`boundary_wrappers::single_use_wrapper`], and `call_ipc`.
//!   Outcome: returns `IpcProducerContractFuture` resolving directly to the exact `Err(IpcContractViolation)` output-conformance variant.
//! - `BRANCH-PRODUCER-CONTRACT-ALL-ACCEPTED-FORMS-CONFORM`: Condition: fixture validation passes and every synchronously materialized multi-sample instance across every accepted input form combination (`AnyLocalCaller`, `ControlPrincipal` over `OsPeerCredentials` and `UserOnlyTokenFile`, and `ControlPrincipalWithLocalPresence` across `Base` `EvmBytes20` and `Chain_PQ` `ProtocolBytes64` principals and declared `IpcPresenceConfirmationSurface`s) succeeds through `accept_ipc_forms` and `call_ipc` and passes outbound and `XA-02` presence receipt-decoder conformance checks.
//!   Decision: accumulates `verified_combinations` and `verified_samples` across all accepted form tuples using checked arithmetic and confirms both counts are non-zero (`XA-01`, `XA-02`, `XA-09`).
//!   Dependency: `accept_ipc_forms` from [`crate::acceptance`], seeded form builders and receipt decoders from [`crate::declaration`], `usize::checked_add`, and `call_ipc`.
//!   Outcome: returns `IpcProducerContractFuture` resolving directly to `Ok(IpcProducerContractReport { member_id: params.declaration.member_id(), verified_combinations, verified_samples })`.
//!
//! Branches (`run_ipc_consumer_contract` under `#[cfg(any(test, feature = "test-support"))]`):
//! - `BRANCH-CONSUMER-CONTRACT-INVALID-FIXTURE`: Condition: `params` or `payload` violates runner fixture or `deps.members` registration preconditions (`ZeroSampleCount`, `ZeroObservedTimestamp`, `InstallingPrincipalForm`, `FingerprintDigestKeyForm`, `MissingControlAuthToken`, `UnregisteredMember`, or `NoAcceptedFormCombinations`), or synchronously constructing/fingerprinting sample plan parameters or boundary products under `payload` returns `Err(source)` (`IpcDeclarationError`, yielding `SampleEncoding`).
//!   Decision: validates runner parameters, fixture principals and `VerificationSecret` wrappers, target member registration in `deps.members`, non-empty accepted combinations, and synchronous sample encoding/fingerprinting (dropping all `!Send` `proptest` handles before `.await`) fail-closed without panicking prior to consumer checks.
//!   Dependency: `PrincipalId::form_descriptor` from [`protocol_products::deployment_identity`], `SecretWrapper::form_descriptor` and `SecretFormDescriptor::material_kind` from [`boundary_wrappers::secret_wrapper`], `IpcMemberDeclaration::member_id`, sample product encoders, and `IpcFrameEnvelopeProduct::input_fingerprint` from [`crate::declaration`], and `BTreeMap::contains_key`.
//!   Outcome: returns `IpcConsumerContractFuture` resolving directly to the exact `Err(IpcContractViolation)` fixture, wiring, or `SampleEncoding` variant.
//! - `BRANCH-CONSUMER-CONTRACT-UNACCEPTED-DESCRIPTOR-OR-BOUND-VIOLATION`: Condition: fixture validation passes and either an accepted relational input combination fails (`AcceptanceRefusedValidCombination` or `CallRejectedAcceptedInput`), an unaccepted closed form-descriptor variant or cross-slot mismatch (`Outbound` in `InboundFrame`, unaccepted frame-bound/principal/presence form, missing or unexpected presence slots, or `EvmBytes20` vs `ProtocolBytes64` principal-form disagreement) is admitted by `accept_ipc_forms` (`AcceptanceAdmittedInvalidCombination`) or by `call_ipc` (`CallAdmittedInvalidInput`), or an exact declared bound check (`256..=1_048_576` frame bytes, `1..=1_024` queue depth, `100..=60_000` deadline ms, `32..=64` token and nonce bytes, `5_000..=300_000` presence TTL ms, and exact `max_inbound_frame_bytes` / `expires_at_unix_millis` cutoffs) fails at a declared bound or succeeds just outside a declared bound (`BoundCheck`).
//!   Decision: verifies accepted multi-input combinations, every unaccepted closed form-descriptor variant and cross-slot relation violation, and exact at-bound acceptance paired with just-outside-bound refusal across [`crate::declaration`], [`crate::acceptance`], and `call_ipc` (`XA-01`, `XA-02`, `XA-09`).
//!   Dependency: `accept_ipc_forms` from [`crate::acceptance`], form-descriptor validators and builders from [`crate::declaration`], and `call_ipc`.
//!   Outcome: returns `IpcConsumerContractFuture` resolving directly to `Err(IpcContractViolation)` naming the offending acceptance, dispatch, or `IpcDeclarationDomain` bound check.
//! - `BRANCH-CONSUMER-CONTRACT-VALUE-REFUSAL-OR-RECOVERY-VIOLATION`: Condition: accepted-form, unaccepted-descriptor, and bound checks pass, and for any malformed-encoding instance (replaying [`crate::declaration`]'s persisted minimal regression fixtures ahead of synchronously materialized malformed-encoding generator cases wrapped under accepted form descriptors) or invalid runtime value (disallowed operation, `AnyLocalCaller` or unconfirmed `ControlPrincipal` escalation attempt, wrong installing `PrincipalId`, wrong `VerificationSecret` token bytes, mismatched mutating `StageIdempotencyKey` or `InputFingerprint`, missing/unexpected/mismatched/expired `SingleUsePresenceNonce`, or replayed `SingleUsePresenceNonce` digest),
//!   `call_ipc` returns `Ok(_)` (`CallAdmittedInvalidInput`), returns `Err(error)` with `error.disposition() != IpcDisposition::ValueRefusal` (`RefusalDisposition`), omits or alters the unconsumed `IpcControlPrincipalProduct` (`MissingRecoveredControlPrincipal`), or omits or consumes the unconsumed `SingleUsePresenceNonce` (`MissingRecoveredPresenceNonce`).
//!   Decision: replays persisted minimal regression fixtures ahead of seeded malformed encodings and dispatches runtime least-authority, principal-authentication, mutating-key/fingerprint, and `XA-02` local-presence violation cases through `call_ipc`, verifying `IpcDisposition::ValueRefusal` together with intact move-only `IpcUnconsumedInputs` extraction (`IpcError::into_unconsumed_inputs`) preserving `SecretWrapper` and `SingleUseWrapper` custody (`XA-01`, `XA-02`, `XA-09`).
//!   Dependency: persisted regression fixtures, malformed-encoding generators, and seeded builders from [`crate::declaration`], `IpcError::disposition` and `IpcError::into_unconsumed_inputs` from [`crate::error`], and `call_ipc`.
//!   Outcome: returns `IpcConsumerContractFuture` resolving directly to `Err(IpcContractViolation)` (`CallAdmittedInvalidInput`, `RefusalDisposition`, `MissingRecoveredControlPrincipal`, or `MissingRecoveredPresenceNonce`).
//! - `BRANCH-CONSUMER-CONTRACT-ALL-OBLIGATIONS-CONFORM`: Condition: fixture validation passes and every accepted multi-input tuple, unaccepted closed form-descriptor refusal, exact at-bound and just-outside-bound check, persisted-regression and seeded malformed-encoding refusal, and runtime least-authority / authentication / `XA-02` presence `ValueRefusal` with move-only input recovery conforms.
//!   Decision: tallies non-zero `verified_accepted_cases`, `verified_unaccepted_descriptor_refusals`, `verified_bound_checks`, and `verified_value_refusals_with_recovery` counts using checked arithmetic (`XA-01`, `XA-02`, `XA-09`).
//!   Dependency: `accept_ipc_forms` from [`crate::acceptance`], persisted regression fixtures, seeded form builders, and malformed-encoding generators from [`crate::declaration`], `IpcError::into_unconsumed_inputs` from [`crate::error`], `usize::checked_add`, and `call_ipc`.
//!   Outcome: returns `IpcConsumerContractFuture` resolving directly to `Ok(IpcConsumerContractReport { member_id: params.declaration.member_id(), verified_accepted_cases, verified_unaccepted_descriptor_refusals, verified_bound_checks, verified_value_refusals_with_recovery })`.
//!
//! Branches (`IpcContractViolation::fmt` for `std::fmt::Display` and `std::error::Error::source` under `#[cfg(any(test, feature = "test-support"))]`):
//! - `BRANCH-CONTRACT-VIOLATION-DISPLAY-AND-SOURCE`: Condition: any closed `IpcContractViolation` variant is formatted through `std::fmt::Display` or inspected through `std::error::Error::source`.
//!   Decision: exhaustive `match` formats a secret-free diagnostic summary from canonical `.name()` spellings and form descriptors alone (never raw `VerificationSecret` or `PresenceConfirmationNonce` bytes), while `source` returns `Some(inner)` for `SampleEncoding`, `AcceptanceRefusedValidCombination`, `CallRejectedAcceptedInput`, `OutboundReceiptDecode`, and `PresenceReceiptDecode` and `None` for direct variants.
//!   Dependency: closed-set `.name()` methods from [`crate::declaration`], [`crate::error`], [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], and [`protocol_products::deployment_identity`], plus `std::fmt::Formatter::write_fmt`.
//!   Outcome: writes secret-free `Display` output or returns `Option<&(dyn std::error::Error + 'static)>`.

#[cfg(any(test, feature = "test-support"))]
mod consumer_bounds;
#[cfg(any(test, feature = "test-support"))]
mod consumer_contract;
#[cfg(any(test, feature = "test-support"))]
mod consumer_malformed_checks;
#[cfg(any(test, feature = "test-support"))]
mod consumer_presence_checks;
#[cfg(any(test, feature = "test-support"))]
mod consumer_runtime_checks;
#[cfg(any(test, feature = "test-support"))]
mod contract_fixtures;
#[cfg(any(test, feature = "test-support"))]
mod contract_samples;
#[cfg(any(test, feature = "test-support"))]
mod contract_violation_fmt;
mod interface;
#[cfg(any(test, feature = "test-support"))]
mod interface_contract;
#[cfg(any(test, feature = "test-support"))]
mod mock;
#[cfg(any(test, feature = "test-support"))]
mod producer_contract;
mod telemetry;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_call_ipc;
#[cfg(test)]
mod test_consumer_contract;
#[cfg(test)]
mod test_consumer_contract_violations;
#[cfg(test)]
mod test_contract_types;
#[cfg(test)]
mod test_harness;
#[cfg(test)]
mod test_harness_synthesis;
#[cfg(test)]
mod test_harness_validation;
#[cfg(test)]
mod test_producer_contract;
#[cfg(test)]
mod test_producer_contract_violations;

#[cfg(any(test, feature = "test-support"))]
pub use self::consumer_contract::run_ipc_consumer_contract;
pub use self::interface::{
    CallIpcFn, IpcCallDeps, IpcCallParams, IpcCallPayload, IpcCallReturn, IpcPortMemberMap,
    SharedIpcPort,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::interface::{
    DEFAULT_CONTRACT_SAMPLES_PER_FORM, IpcConsumerContractFuture, IpcConsumerContractReport,
    IpcConsumerContractReturn, IpcContractFixturePayload, IpcContractRunnerParams,
    IpcContractViolation, IpcControlAuthTokenMap, IpcProducerContractFuture,
    IpcProducerContractReport, IpcProducerContractReturn, RunIpcConsumerContractFn,
    RunIpcProducerContractFn,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock::{
    IpcCallDepsOverrides, IpcCallParamsOverrides, IpcCallPayloadOverrides,
    IpcConsumerContractReportOverrides, IpcContractFixturePayloadOverrides,
    IpcContractRunnerParamsOverrides, IpcProducerContractReportOverrides, build_ipc_call_deps,
    build_ipc_call_params, build_ipc_call_payload, build_ipc_consumer_contract_report,
    build_ipc_contract_fixture_payload, build_ipc_contract_runner_params,
    build_ipc_producer_contract_report, mock_call_ipc, mock_run_ipc_consumer_contract,
    mock_run_ipc_producer_contract,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::producer_contract::run_ipc_producer_contract;

use std::fmt::{Debug, Formatter};
use std::sync::Arc;

use boundary_wrappers::idempotency_primitives::MIN_ISSUED_AT_UNIX_MILLIS;
use tracing::Instrument;

use crate::declaration::IpcDeclarationError;
use crate::error::{
    IpcError, IpcLiveRefusalDetail, IpcPreEffectDisposition, IpcUnconsumedInputs,
    PreEffectRefusalErrorParams,
};
use crate::port::{IpcCallFuture, IpcPortPayload};

use self::telemetry::{
    CallSpanMetadata, build_call_ipc_span, compute_duration_millis, emit_call_refusal_event,
    emit_call_success_event,
};

struct MemberIdsDebug<'a>(&'a IpcPortMemberMap);

impl Debug for MemberIdsDebug<'_> {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_list().entries(self.0.keys()).finish()
    }
}

impl Debug for IpcCallDeps {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IpcCallDeps")
            .field("member_ids", &MemberIdsDebug(&self.members))
            .finish()
    }
}

impl IpcCallPayload {
    /// Consumes `self` by move into [`IpcPortPayload`] without cloning or consuming single-use custody.
    #[must_use]
    pub fn into_port_payload(self) -> IpcPortPayload {
        IpcPortPayload {
            idempotency_key: self.idempotency_key,
            input_fingerprint: self.input_fingerprint,
            observed_at_unix_millis: self.observed_at_unix_millis,
            input: self.input,
        }
    }
}

/// Sole `ipc-port` family call entrypoint resolving the selected [`crate::declaration::IpcIdentifier`] member in `deps.members`, validating caller-supplied `observed_at_unix_millis`, attaching a secret-free workspace `tracing` span via [`tracing::Instrument::instrument`], and delegating to [`crate::port::IIpcPort::invoke`] (`XA-01`, `XA-02`, `XA-09`).
///
/// # Examples
///
/// ```
/// // Covers: XA-01, XA-02, XA-09, BRANCH-CALL-UNSELECTED-IDENTIFIER, BRANCH-CALL-ZERO-OBSERVED-TIMESTAMP, BRANCH-CALL-MEMBER-SUCCESS-NON-PRESENCE
/// // Contract: call_ipc refuses unregistered identifiers and zero observed timestamps with unconsumed-input recovery, and returns member Ok(IpcOutput) outcomes directly.
/// // Arrange: an in-memory IIpcPort registered for UnixSocket returning NotRequired for PackageResolve, an empty IpcCallDeps, and conforming PackageResolve payloads.
/// // Act: poll call_ipc for an unregistered NamedPipe call, a zero-timestamp UnixSocket call, and a valid UnixSocket call.
/// // Assert: unregistered returns UnselectedIdentifier with recovered caller_principal, zero timestamp returns ZeroTimestamp with member_id Some(UnixSocket) and recovered caller_principal, and valid call returns Ok(IpcOutput) with NotRequired.
/// use std::collections::{BTreeMap, BTreeSet};
/// use std::future::Future;
/// use std::sync::Arc;
/// use std::task::{Context, Poll, Waker};
/// use boundary_wrappers::idempotency_primitives::{
///     CORRELATION_ID_BYTE_LENGTH, IdempotencyScopeKind, InputFingerprint,
///     InputFingerprintConstructorParams, STAGE_IDENTITY_DIGEST_BYTE_LENGTH, StageIdempotencyKey,
///     StageIdempotencyKeyConstructorParams,
/// };
/// use boundary_wrappers::secret_wrapper::{KEYED_DIGEST_BYTE_LENGTH, KeyedDigest};
/// use ipc_port::call::{
///     IpcCallDeps, IpcCallParams, IpcCallPayload, IpcPortMemberMap, SharedIpcPort, call_ipc,
/// };
/// use ipc_port::declaration::{
///     IpcCallerAuthorityTier, IpcControlPrincipalConstructorParams,
///     IpcControlPrincipalFormDescriptor, IpcControlPrincipalProduct, IpcControlPrincipalView,
///     IpcDeclarationError, IpcEndpointLabel, IpcEndpointLabelConstructorParams,
///     IpcFrameBoundFormDescriptor, IpcFrameDirection, IpcFrameEnvelopeConstructorParams,
///     IpcFrameEnvelopeFormDescriptor, IpcFrameEnvelopeProduct, IpcFrameEnvelopeView,
///     IpcIdentifier, IpcOperationIdentifier, IpcPlanParameters,
///     IpcPlanParametersConstructorParams, IpcPrincipalAuthMechanism, MIN_PRE_PARSE_FRAME_BYTES,
/// };
/// use ipc_port::error::{IpcDisposition, IpcRefusalDetail};
/// use ipc_port::port::{
///     IIpcPort, IpcCallFuture, IpcInput, IpcOutput, IpcPortAuthorityBinding, IpcPortParams,
///     IpcPortPayload, IpcPresenceConfirmationOutcome,
/// };
///
/// struct EchoPackagePort {
///     outbound_form: IpcFrameEnvelopeFormDescriptor,
/// }
///
/// impl IIpcPort for EchoPackagePort {
///     fn invoke<'a>(&'a self, _params: IpcPortParams, payload: IpcPortPayload) -> IpcCallFuture<'a> {
///         let outbound_form = self.outbound_form;
///         Box::pin(async move {
///             let outbound_frame = IpcFrameEnvelopeProduct::try_new(IpcFrameEnvelopeConstructorParams {
///                 form_descriptor: outbound_form,
///                 view: IpcFrameEnvelopeView {
///                     direction: IpcFrameDirection::Outbound,
///                     operation: IpcOperationIdentifier::PackageResolve,
///                     correlation_id: *payload.idempotency_key.correlation_id(),
///                     idempotency_key: None,
///                     payload_body: b"resolved".to_vec(),
///                 },
///             })
///             .map_err(|err| {
///                 ipc_port::error::IpcError::from_pre_effect_refusal(
///                     ipc_port::error::PreEffectRefusalErrorParams {
///                         disposition: ipc_port::error::IpcPreEffectDisposition::ValueRefusal,
///                         member_id: Some(IpcIdentifier::UnixSocket),
///                         refusal_detail: ipc_port::error::IpcLiveRefusalDetail::BoundaryDeclaration(err),
///                         unconsumed_inputs: ipc_port::error::IpcUnconsumedInputs {
///                             control_principal: Some(payload.input.caller_principal),
///                             presence_nonce: payload.input.presence_nonce,
///                         },
///                     },
///                 )
///             })?;
///             Ok(IpcOutput {
///                 outbound_frame,
///                 presence_outcome: IpcPresenceConfirmationOutcome::NotRequired,
///             })
///         })
///     }
/// }
///
/// // Arrange
/// let frame_bound = IpcFrameBoundFormDescriptor::LengthPrefixedBoundedFrame {
///     max_inbound_frame_bytes: MIN_PRE_PARSE_FRAME_BYTES,
///     max_outbound_frame_bytes: MIN_PRE_PARSE_FRAME_BYTES,
///     max_inbound_queue_depth: 16,
/// };
/// let inbound_form = IpcFrameEnvelopeFormDescriptor::FramedOperationEnvelope {
///     direction: IpcFrameDirection::Inbound,
///     frame_bound,
///     authority_tier: IpcCallerAuthorityTier::AnyLocalCaller,
///     requires_idempotency_key: false,
/// };
/// let outbound_form = IpcFrameEnvelopeFormDescriptor::FramedOperationEnvelope {
///     direction: IpcFrameDirection::Outbound,
///     frame_bound,
///     authority_tier: IpcCallerAuthorityTier::AnyLocalCaller,
///     requires_idempotency_key: false,
/// };
/// let port_params = IpcPortParams {
///     plan_params: IpcPlanParameters::try_new(IpcPlanParametersConstructorParams {
///         endpoint_label: IpcEndpointLabel::try_new(IpcEndpointLabelConstructorParams {
///             label: "chaintorrent.pkg.v1".to_owned(),
///         })?,
///         frame_bound,
///         allowed_operations: BTreeSet::from([IpcOperationIdentifier::PackageResolve]),
///         max_caller_authority_tier: IpcCallerAuthorityTier::AnyLocalCaller,
///         required_presence_surfaces: BTreeSet::new(),
///         presence_ttl_millis: None,
///         request_deadline_millis: 1_000,
///     })?,
///     authority_binding: IpcPortAuthorityBinding::PackageCallerOnly,
///     accepted_inbound_frame_forms: BTreeSet::from([inbound_form]),
///     emitted_outbound_frame_forms: BTreeSet::from([outbound_form]),
/// };
/// let port: SharedIpcPort = Arc::new(EchoPackagePort { outbound_form });
/// let wired_deps = IpcCallDeps {
///     members: BTreeMap::from([(IpcIdentifier::UnixSocket, port)]),
/// };
/// let empty_deps = IpcCallDeps { members: IpcPortMemberMap::new() };
/// let key = StageIdempotencyKey::try_new(StageIdempotencyKeyConstructorParams {
///     scope_kind: IdempotencyScopeKind::StageExecution,
///     correlation_id: [0x31_u8; CORRELATION_ID_BYTE_LENGTH],
///     stage_identity_digest: [0x22_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH],
///     issued_at_unix_millis: 1_700_000_000_000,
/// })?;
/// let fp = InputFingerprint::try_new(InputFingerprintConstructorParams {
///     digest: KeyedDigest { bytes: [0x55_u8; KEYED_DIGEST_BYTE_LENGTH] },
/// })?;
/// let make_payload = |observed_at_unix_millis: u64| -> Result<IpcCallPayload, Box<dyn std::error::Error>> {
///     let inbound_frame = IpcFrameEnvelopeProduct::try_new(IpcFrameEnvelopeConstructorParams {
///         form_descriptor: inbound_form,
///         view: IpcFrameEnvelopeView {
///             direction: IpcFrameDirection::Inbound,
///             operation: IpcOperationIdentifier::PackageResolve,
///             correlation_id: [0x31_u8; CORRELATION_ID_BYTE_LENGTH],
///             idempotency_key: None,
///             payload_body: b"req".to_vec(),
///         },
///     })?;
///     let caller_principal = IpcControlPrincipalProduct::try_new(IpcControlPrincipalConstructorParams {
///         form_descriptor: IpcControlPrincipalFormDescriptor::PackageCallerOnly,
///         view: IpcControlPrincipalView {
///             authority_tier: IpcCallerAuthorityTier::AnyLocalCaller,
///             auth_mechanism: IpcPrincipalAuthMechanism::UnauthenticatedLocal,
///             principal: None,
///             auth_token: None,
///         },
///     })?;
///     Ok(IpcCallPayload {
///         idempotency_key: key,
///         input_fingerprint: fp,
///         observed_at_unix_millis,
///         input: IpcInput { inbound_frame, caller_principal, presence_nonce: None },
///     })
/// };
///
/// // Act
/// let mut cx = Context::from_waker(Waker::noop());
/// let Poll::Ready(unselected) = call_ipc(
///     &empty_deps,
///     IpcCallParams { identifier: IpcIdentifier::NamedPipe, port_params: port_params.clone() },
///     make_payload(1_700_000_005_000)?,
/// ).as_mut().poll(&mut cx) else { return Err("future must resolve immediately".into()); };
/// let Poll::Ready(zero_ts) = call_ipc(
///     &wired_deps,
///     IpcCallParams { identifier: IpcIdentifier::UnixSocket, port_params: port_params.clone() },
///     make_payload(0)?,
/// ).as_mut().poll(&mut cx) else { return Err("future must resolve immediately".into()); };
/// let Poll::Ready(ok_out) = call_ipc(
///     &wired_deps,
///     IpcCallParams { identifier: IpcIdentifier::UnixSocket, port_params },
///     make_payload(1_700_000_005_000)?,
/// ).as_mut().poll(&mut cx) else { return Err("future must resolve immediately".into()); };
///
/// // Assert
/// let Err(unselected_err) = unselected else { return Err("expected UnselectedIdentifier".into()); };
/// assert_eq!(unselected_err.disposition(), IpcDisposition::ValueRefusal);
/// assert_eq!(unselected_err.member_id(), None);
/// assert_eq!(unselected_err.refusal_detail(), Some(&IpcRefusalDetail::UnselectedIdentifier { identifier: IpcIdentifier::NamedPipe }));
/// assert!(unselected_err.into_unconsumed_inputs().control_principal.is_some());
///
/// let Err(zero_ts_err) = zero_ts else { return Err("expected ZeroTimestamp".into()); };
/// assert_eq!(zero_ts_err.disposition(), IpcDisposition::ValueRefusal);
/// assert_eq!(zero_ts_err.member_id(), Some(IpcIdentifier::UnixSocket));
/// assert_eq!(zero_ts_err.refusal_detail(), Some(&IpcRefusalDetail::BoundaryDeclaration(IpcDeclarationError::ZeroTimestamp)));
/// assert!(zero_ts_err.into_unconsumed_inputs().control_principal.is_some());
///
/// let output = ok_out?;
/// assert_eq!(output.presence_outcome, IpcPresenceConfirmationOutcome::NotRequired);
/// assert_eq!(output.outbound_frame.form_descriptor(), outbound_form);
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[must_use]
pub fn call_ipc<'a>(
    deps: &'a IpcCallDeps,
    params: IpcCallParams,
    payload: IpcCallPayload,
) -> IpcCallFuture<'a> {
    let selected_member = deps.members.get(&params.identifier).map(Arc::clone);
    let duration_millis = compute_duration_millis(
        payload.idempotency_key.issued_at_unix_millis(),
        payload.observed_at_unix_millis,
    );
    let span = build_call_ipc_span(CallSpanMetadata {
        idempotency_key: payload.idempotency_key,
        member_id: params.identifier,
        endpoint_label: params.port_params.plan_params.endpoint_label().as_str(),
        request_deadline_millis: params.port_params.plan_params.request_deadline_millis(),
        inbound_frame_form: payload.input.inbound_frame.form_descriptor(),
        caller_principal_form: payload.input.caller_principal.form_descriptor(),
        presence_nonce_form: payload
            .input
            .presence_nonce
            .as_ref()
            .map(crate::declaration::SingleUsePresenceNonce::form_descriptor),
    });

    Box::pin(
        async move {
            let Some(member) = selected_member else {
                let error = IpcError::from_pre_effect_refusal(PreEffectRefusalErrorParams {
                    disposition: IpcPreEffectDisposition::ValueRefusal,
                    member_id: None,
                    refusal_detail: IpcLiveRefusalDetail::UnselectedIdentifier {
                        identifier: params.identifier,
                    },
                    unconsumed_inputs: IpcUnconsumedInputs {
                        control_principal: Some(payload.input.caller_principal),
                        presence_nonce: payload.input.presence_nonce,
                    },
                });
                emit_call_refusal_event(&error, duration_millis);
                return Err(error);
            };

            if payload.observed_at_unix_millis < MIN_ISSUED_AT_UNIX_MILLIS {
                let error = IpcError::from_pre_effect_refusal(PreEffectRefusalErrorParams {
                    disposition: IpcPreEffectDisposition::ValueRefusal,
                    member_id: Some(params.identifier),
                    refusal_detail: IpcLiveRefusalDetail::BoundaryDeclaration(
                        IpcDeclarationError::ZeroTimestamp,
                    ),
                    unconsumed_inputs: IpcUnconsumedInputs {
                        control_principal: Some(payload.input.caller_principal),
                        presence_nonce: payload.input.presence_nonce,
                    },
                });
                emit_call_refusal_event(&error, 0_u64);
                return Err(error);
            }

            let result = member
                .invoke(params.port_params, payload.into_port_payload())
                .await;
            match &result {
                Ok(output) => emit_call_success_event(output, duration_millis),
                Err(error) => emit_call_refusal_event(error, duration_millis),
            }
            result
        }
        .instrument(span),
    )
}
