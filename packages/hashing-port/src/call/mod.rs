//! Single `hashing-port` family call entrypoint and reusable `test-support` producer and consumer contract test runners over [`crate::declaration`], [`crate::error`], [`crate::port`], [`crate::acceptance`], [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`boundary_wrappers::idempotency_primitives`], and [`protocol_products::merkle_commitment`].
//!
//! Dispatches verified-streaming Merkle commitment, outboard, slice, and custody-challenge verification, raw `bytes64` digest, and extendable-output (`XOF`) invocations to constructed [`crate::port`] members selected by [`crate::declaration`] identifiers after receipt form verification via [`crate::acceptance`], returning boundary products over [`crate::declaration`], [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`boundary_wrappers::idempotency_primitives`], and [`protocol_products::merkle_commitment`] or typed failures from [`crate::error`], and exports reusable producer and consumer contract runners behind `test-support`.
//! Sits at the top of `hashing-port` with zero concrete or adapter package dependencies, zero leaked algebraic-capability types, zero concrete sponge or `SHAKE256` pinning on the port, and zero operation deriving an identity from a name, so every stage and adapter invokes `CT-MERKLE-512-4K-V1` and classical `BLAKE3`/`Bao` members solely through `call_hashing` without receiving concrete handles.
#![cfg_attr(
    test,
    doc = "",
    doc = " Also cross-references [`telemetry_capture::capture`] for `#[cfg(test)]` telemetry assertions via `telemetry-capture` (`[dev-dependencies]`, `features = [\"test-support\"]`)."
)]
//!
//! Requirements:
//! - `CR-02@v3`
//! - `CR-11@v2`
//!
//! Architectural surface and owned types:
//! - Registered member entry, deterministic collaborator map, and stage call parameters:
//!   - `HashingCallMember { pub declaration: HashingMemberDeclaration, pub port: SharedHashingPort }` (`Clone`, metadata-only `std::fmt::Debug` formatting `declaration` alone without requiring `Debug` on `dyn IHashingPort` or touching secret bytes, `Send + Sync + 'static`):
//!     - Declaration-pairing rationale: `IHashingPort` ([`crate::port`]) declares only cohesive `invoke` to stay minimal and `dyn`-compatible, so `HashingCallMember` pairs each constructed `SharedHashingPort` handle beside its static `HashingMemberDeclaration` ([`crate::declaration`]), allowing `call_hashing` to confirm `declaration.identifier() == params.identifier`, run pre-dispatch receipt form verification via `accept_hashing_forms` ([`crate::acceptance`]), and check emitted `HashingOutput::form()` agreement after invocation.
//!   - `HashingCallDeps { pub members: BTreeMap<HashingIdentifier, HashingCallMember> }` (`Clone`, `Debug`, `Send + Sync + 'static`, omitting production `Default` and keying constructed members in a canonically ordered `BTreeMap` over `HashingIdentifier` rather than an unordered hash map).
//!   - `HashingCallParams { pub identifier: HashingIdentifier, pub plan_params: HashingStagePlanParams }` (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`) carrying the admitted member selection and stage plan parameters from [`crate::declaration`], exposing `identifier(&self) -> HashingIdentifier`, `operation_kind(&self) -> HashingOperationKind` (delegating to `self.plan_params.operation_kind()`), and `into_port_params(self) -> HashingPortParams`.
//! - Four-slot family call signature and sole dispatch entrypoint (returning `HashingOutput` from [`crate::declaration`] or `HashingError` from [`crate::error`] directly with zero per-function return wrapper struct):
//!   - `HashingCallReturn = Result<HashingOutput, HashingError>` and `HashingCallFn = fn(&HashingCallDeps, HashingCallParams, HashingPortPayload) -> HashingCallReturn` (reusing `HashingPortPayload` from [`crate::port`] directly so issue-time `StageIdempotencyKey` from [`boundary_wrappers::idempotency_primitives`] and move-only `HashingInvocationEnvelope` forward into `IHashingPort::invoke` with zero re-wrapping and zero secret or single-use byte copies).
//!   - `call_hashing(deps: &HashingCallDeps, params: HashingCallParams, payload: HashingPortPayload) -> HashingCallReturn`:
//!     - Direct workspace `tracing` span and secret-free outcome instrumentation:
//!       - Enters a direct `tracing::info_span!("hashing_port.call", ...)` span carrying `run_key` (lowercase hexadecimal encoding of `payload.idempotency_key.correlation_id()`), `stage_id` (`"<scope_kind>:<stage_identity_digest_hex>"` pairing `payload.idempotency_key.scope_kind().name()` with lowercase hexadecimal encoding of `payload.idempotency_key.stage_identity_digest()` from [`boundary_wrappers::idempotency_primitives`]), and `member_id` (`params.identifier.name()` from [`crate::declaration`]), alongside `operation_kind` (`params.operation_kind().name()`) and `invocation_kind` (`payload.kind().name()` from [`crate::port`]), with zero injected logger or metrics adapter.
//!       - Measures elapsed call duration strictly as operational telemetry (`duration_micros: u64` via `u64::try_from(started_at.elapsed().as_micros()).unwrap_or(u64::MAX)` from monotonic `std::time::Instant::now()` under `#[cfg(not(target_arch = "wasm32"))]` and `0_u64` under `#[cfg(target_arch = "wasm32")]`).
//!       - Telemetry-duration rationale: `hashing-port` is a synchronous pure in-process deterministic leaf family (`HashingEffectProfile::PureInProcessDeterministic`) holding zero `clock-port` dependency, and `duration_micros` is recorded solely inside the structured `tracing` outcome event without influencing any branch decision, return value, or error payload.
//!       - Emits a structured `tracing::info!` completion event inside `"hashing_port.call"` on `Ok(output)` recording `duration_micros`, `operation_kind = output.form().operation_kind().name()`, `output_form_kind = HashingSlotForm::StageOutput(output.form()).kind_name()`, and the secret-free closed `HashingSlotForm::StageOutput(output.form())` descriptor summary from [`crate::error`] (never raw secret, single-use, or slice bytes).
//!       - Emits a structured `tracing::warn!` failure event inside `"hashing_port.call"` on every `Err(error)` return path recording `duration_micros`, concrete-independent `disposition = error.disposition().name()`, `cause_kind` (`"member_source"` or `"refusal_detail"` over `error.cause()`), optional `cause_member_id = error.member_identifier().map(HashingIdentifier::name)`, and `unconsumed_single_use_count = error.unconsumed_single_use_inputs().len()`.
//!         Records concrete-independent `refusal_detail` strictly from `error.refusal_detail()` as owning identifiers and closed form descriptors (`HashingReceiptSlot::kind_name`, `HashingReceiptSlot::target_name`, `HashingSlotForm::kind_name`, and secret-free `HashingSlotForm` summaries on `ReceiptFormRefusal`; `HashingIdentifier::name` on `UnselectedIdentifier`; data-only `SettlementOutcomeEnvelope` version and outcome-kind metadata on `ReplayedFailure`; canonical closed refusal-kind spellings on `LiveLeaseConflict`, `KeyPayloadMismatch`, and `AlreadyClaimedSingleUseOutput`), never emitting `Debug` or `Display` text as keys, raw secrets, single-use payload bytes, or opaque member-error dumps.
//!       - Captures and asserts all required `"hashing_port.call"` spans and structured `tracing::info!` / `tracing::warn!` outcome events in `#[cfg(test)]` unit tests exclusively through `telemetry_capture::capture::arm` (`telemetry-capture` in `[dev-dependencies]` with `features = ["test-support"]`), arming with caller target filter `targets: vec!["hashing_port::call".to_owned()]` and bounded `max_records: 8_usize`.
//!         Disarms via `CaptureGuard::finish` before any subsequent `arm` on the same thread, asserts directly on `CapturedTelemetry` (`spans` and `events`), and holds zero local `tracing::Subscriber`, zero `set_global_default` / `set_default` / `with_default` / `rebuild_interest_cache` calls, zero local capture-harness wrapper, and zero retries, warm-up calls, yields, sleeps, or locks (`CR-02@v3`, `CR-11@v2`).
//!   - Pre-dispatch receipt-refusal projection rationale: when `accept_hashing_forms` refuses a `Fresh` input form ahead of `IHashingPort::invoke`, `call_hashing` maps slot-identifying `HashingCompositionRefusal` variants onto `HashingReceiptSlot::InputSlot(slot)` with that slot's present `HashingSlotForm` and maps stage-envelope, absent-slot, or cross-slot refusals onto `HashingReceiptSlot::StageInputEnvelope(operation)` with `HashingSlotForm::StageInput(input_form)`, moving any unconsumed `SingleUseWrapper` ([`boundary_wrappers::single_use_wrapper`]) inputs out of `payload` into `HashingError` (`ValueRefusal`, `ReceiptFormRefusal`) without calling the member port.
//! - Behind `#[cfg(any(test, feature = "test-support"))]`:
//!   - Owned production-surface builders and function mock (mocking zero symbols imported from sibling or upstream folders):
//!     - `HashingCallMemberOverrides` (`#[derive(Default)]`), `build_hashing_call_member(port: SharedHashingPort, overrides: HashingCallMemberOverrides) -> HashingCallMember` (taking handed `port: SharedHashingPort` ahead of `overrides`), `HashingCallDepsOverrides`, `build_hashing_call_deps`, `HashingCallParamsOverrides`, `build_hashing_call_params`, and `mock_call_hashing` implementing `HashingCallFn`.
//!   - Reusable four-slot producer-contract test runner `run_hashing_producer_contract(deps: &HashingProducerContractDeps, params: HashingProducerContractParams, payload: HashingProducerContractPayload) -> HashingProducerContractReturn` (`HashingProducerContractFn`, `mock_run_hashing_producer_contract`):
//!     - Closed check identifier `HashingProducerContractCheck` (`OutputDescriptorMatchesComputed`, `MerkleOutputReceiptConformance`, `SingleFamilyOutputReceiptConformance`, `NoAcceptedOperationCovered`; `Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, zero shared prefix or suffix, `ALL` in strictly ascending `Ord` and `wire_code` order `1_u8..=4_u8` reserving `0_u8`, `name`, `wire_code`).
//!     - Runner types and builders:
//!       - Collaborators and parameters: `HashingProducerContractDeps { pub declaration: HashingMemberDeclaration, pub port: SharedHashingPort }` (`Clone`, metadata-only `Debug`) and `HashingProducerContractParams { pub seed: [u8; 32], pub generated_cases_per_operation: u32 }` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`).
//!       - Move-only regression inputs: `HashingProducerContractRegressionCase { pub plan_params: HashingStagePlanParams, pub payload: HashingPortPayload, pub challenge_request_context: Option<MerkleCustodyChallengeProduct> }` and `HashingProducerContractPayload { pub regression_cases: Vec<HashingProducerContractRegressionCase> }` (both omitting `Clone` and `Copy`, implementing `Debug`, `PartialEq`, and `Eq`).
//!       - Return and failure types: `HashingProducerContractSuccessReturn { pub cases_verified: usize }` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`), `HashingProducerContractError { pub failed_check: HashingProducerContractCheck, pub operation: HashingOperationKind, pub detail: String }` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`), and `<Type>Overrides` + `build_<type>` builders for all six structs (taking handed `port: SharedHashingPort` on `build_hashing_producer_contract_deps`).
//!     - Self-consistent cryptographic derivation rationale: because `ExtractVerifiedSlice`, `VerifySliceProof`, `AnswerCustodyChallenge`, and `AuditCustodyResponse` verify cryptographic Merkle commitments and Bao proof paths under `deps.declaration.commitment_scheme_id()`, accepted-form checks replay `payload.regression_cases` ahead of seeded `proptest` generation (`FileFailurePersistence::SourceParallel("proptest-regressions")`) over form-builder byte, secret ([`boundary_wrappers::secret_wrapper`]), and single-use ([`boundary_wrappers::single_use_wrapper`]) samples.
//!       Genuine outboards, roots, slices (populating and verifying `leading_leaf_prefix_bytes` and `trailing_leaf_suffix_bytes` across leaf/EOF-aligned and non-leaf-aligned slice windows), and audit packets are derived through `call_hashing` (`CommitMerkle` → `ExtractVerifiedSlice` → `VerifySliceProof` and `CommitMerkle` → `AnswerCustodyChallenge` → `AuditCustodyResponse`), proving every emitted output matches its computed `HashingOutputForm` and passes its owning `decode_receipt` conformance check in [`protocol_products::merkle_commitment`] (including relational `expected_request: Some(&challenge_request)`) and [`crate::declaration`].
//!   - Reusable four-slot consumer-contract test runner `run_hashing_consumer_contract(deps: &HashingConsumerContractDeps, params: HashingConsumerContractParams, payload: HashingConsumerContractPayload) -> HashingConsumerContractReturn` (`HashingConsumerContractFn`, `mock_run_hashing_consumer_contract`):
//!     - Closed check and expectation identifiers (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, zero shared prefix or suffix, `ALL` in strictly ascending `Ord` and `wire_code` order reserving `0_u8`, `name`, `wire_code`): `HashingConsumerContractCheck` (`AcceptedFormCombinationSucceeds`, `UnacceptedDescriptorVariantRefused`, `DeclaredBoundaryAcceptanceAndRefusal`, `MalformedOrInvalidValueRefused`, `SingleUseInputsRecoveredOnRefusal`, `ZeroConsumerCasesExecuted`; `1_u8..=6_u8`) and `HashingConsumerRegressionExpectation` (`Succeeds`, `FailsWithValueRefusal`; `1_u8..=2_u8`).
//!     - Runner types and builders:
//!       - Collaborators and parameters: `HashingConsumerContractDeps { pub declaration: HashingMemberDeclaration, pub port: SharedHashingPort }` (`Clone`, metadata-only `Debug`) and `HashingConsumerContractParams { pub seed: [u8; 32], pub generated_cases_per_check: u32 }` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`).
//!       - Move-only regression inputs: `HashingConsumerContractRegressionCase { pub expectation: HashingConsumerRegressionExpectation, pub plan_params: HashingStagePlanParams, pub payload: HashingPortPayload, pub expected_recovered_single_use_inputs: Vec<SingleUseWrapper> }` and `HashingConsumerContractPayload { pub regression_cases: Vec<HashingConsumerContractRegressionCase> }` (both omitting `Clone` and `Copy`, implementing `Debug`, `PartialEq`, and `Eq`).
//!       - Return and failure types: `HashingConsumerContractSuccessReturn { pub cases_verified: usize }` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`), `HashingConsumerContractError { pub failed_check: HashingConsumerContractCheck, pub operation: HashingOperationKind, pub detail: String }` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`), and `<Type>Overrides` + `build_<type>` builders for all six structs (taking handed `port: SharedHashingPort` on `build_hashing_consumer_contract_deps`).
//!     - Consumer-contract coverage: replays persisted `payload.regression_cases` before seeded `proptest` generation (`FileFailurePersistence::SourceParallel("proptest-regressions")`) to prove accepted-form and boundary conformance alongside fail-closed refusal and single-use recovery:
//!       - Accepted-form, unaccepted-descriptor, and declared-bound checks: every accepted form and cross-slot relational tuple succeeds, every unaccepted closed form-descriptor variant and cross-slot mismatch is refused, and acceptance holds at each declared bound while refusal holds just outside each declared bound across all declared byte ceilings (`max_public_input_bytes`, `max_secret_input_bytes`, `max_single_use_input_bytes`, `max_verified_slice_bytes`, `max_domain_tag_bytes`, `max_xof_output_bytes`, `max_secret_xof_output_bytes`, and `BYTES64_DIGEST_BYTE_LENGTH`).
//!       - Malformed-value refusal and single-use recovery checks: shrinking malformed-encoding generators (`arb_malformed_hashing_*`, `arb_malformed_merkle_*`, `arb_mismatched_merkle_custody_challenge_pair`), corrupted cryptographic proofs/roots/secrets/ranges/boundary-leaf witness bytes (`leading_leaf_prefix_bytes` and `trailing_leaf_suffix_bytes`), and `HashingInvocationEnvelope::ResumeByKey` fail with `HashingDisposition::ValueRefusal`, and all unconsumed `SingleUseWrapper` inputs recover unchanged by move on refusal.
//!
//! Branches (`HashingCallParams` and `#[cfg(any(test, feature = "test-support"))]` `HashingProducerContractCheck`, `HashingConsumerContractCheck`, `HashingConsumerRegressionExpectation`, `HashingProducerContractParams`, and `HashingConsumerContractParams` canonical `Ord`, `ALL`, and `wire_code` ordering):
//! - `BRANCH-CLOSED-SET-ORDER`: Condition: `HashingCallParams` values are compared across distinct `HashingIdentifier` and `HashingStagePlanParams` fields, and under `#[cfg(any(test, feature = "test-support"))]` `HashingProducerContractCheck::ALL`, `HashingConsumerContractCheck::ALL`, and `HashingConsumerRegressionExpectation::ALL` are inspected across adjacent pairs and `BTreeSet` insertion alongside `HashingProducerContractParams` and `HashingConsumerContractParams`.
//!   Decision: derived `Ord` orders `HashingCallParams` deterministically by `identifier` then `plan_params`, ranks every parameterless closed check or expectation set in strictly ascending `ALL` and `wire_code` order (`1_u8..=N_u8`), and orders contract-runner parameter structs by `seed` then case count.
//!   Dependency: `Ord::cmp`, `HashingIdentifier::cmp`, `HashingStagePlanParams::cmp`, `HashingProducerContractCheck::wire_code`, `HashingConsumerContractCheck::wire_code`, `HashingConsumerRegressionExpectation::wire_code`.
//!   Outcome: returns `std::cmp::Ordering` with every `ALL` slice and `wire_code` sequence strictly ascending, `BTreeSet` iteration matching `ALL`, and struct values ordered deterministically by declared fields.
//!
//! Branches (`HashingCallParams::identifier`, `operation_kind`, and `into_port_params`):
//! - `BRANCH-CALL-PARAMS-PROJECTIONS`: Condition: caller queries `identifier(&self)` or `operation_kind(&self)` on `&HashingCallParams`, or consumes `self` via `into_port_params(self)`.
//!   Decision: returns `self.identifier` by copy, delegates `operation_kind` to `self.plan_params.operation_kind()`, or moves `self.plan_params` into `HashingPortParams { plan_params: self.plan_params }`.
//!   Dependency: `HashingStagePlanParams::operation_kind`.
//!   Outcome: returns `HashingIdentifier`, `HashingOperationKind`, or `HashingPortParams`.
//!
//! Branches (`HashingCallMember::fmt` for `std::fmt::Debug`, and `#[cfg(any(test, feature = "test-support"))]` `HashingProducerContractDeps::fmt`, `HashingConsumerContractDeps::fmt`, `HashingProducerContractError::fmt`, and `HashingConsumerContractError::fmt`):
//! - `BRANCH-CALL-DIAGNOSTICS-SECRET-FREE`: Condition: `HashingCallMember` is formatted via `std::fmt::Debug`, or under `#[cfg(any(test, feature = "test-support"))]` `HashingProducerContractDeps`, `HashingConsumerContractDeps`, `HashingProducerContractError`, or `HashingConsumerContractError` is formatted via `Debug` or `Display`.
//!   Decision: renders `declaration` metadata alone on `HashingCallMember`, `HashingProducerContractDeps`, and `HashingConsumerContractDeps` without requiring `Debug` on `dyn IHashingPort`, and formats canonical check and operation spellings (`name`) plus non-secret failure detail on contract errors without reading or emitting raw secret or single-use payload bytes.
//!   Dependency: `HashingMemberDeclaration::fmt`, `HashingProducerContractCheck::name`, `HashingConsumerContractCheck::name`, `HashingOperationKind::name`, `std::fmt::Formatter::debug_struct`, `std::fmt::Formatter::write_fmt`.
//!   Outcome: writes secret-free diagnostic output safe for direct workspace instrumentation and returns `std::fmt::Result`.
//!
//! Branches (`call_hashing`):
//! - `BRANCH-CALL-UNSELECTED-MEMBER@v2`: Condition: `deps.members.get(&params.identifier)` returns `None`, or returns `Some(member)` whose `member.declaration.identifier() != params.identifier`.
//!   Decision: inside the `"hashing_port.call"` `tracing` span carrying `(run_key, stage_id, member_id)`, extracts all unconsumed `SingleUseWrapper` inputs from `payload` by move via `payload.into_unconsumed_single_use_wrappers()` without calling any `IHashingPort` handle or committing single-use custody, constructs a pre-effect `ValueRefusal` carrying `HashingRecoverableRefusalDetail::UnselectedIdentifier { identifier: params.identifier }`, and emits a secret-free structured `tracing::warn!` outcome event recording `duration_micros` and concrete-independent failure metadata.
//!   Dependency: `BTreeMap::get`, `HashingMemberDeclaration::identifier`, `HashingPortPayload::into_unconsumed_single_use_wrappers`, `HashingError::new`, `tracing::info_span!`, `tracing::warn!`.
//!   Outcome: emits the structured `tracing::warn!` failure event inside `"hashing_port.call"` (verified in `#[cfg(test)]` exclusively via `telemetry_capture::capture::arm`) and returns `Err(HashingError)` with `HashingDisposition::ValueRefusal`, `HashingRefusalDetail::UnselectedIdentifier { identifier: params.identifier }`, and all unconsumed `SingleUseWrapper` inputs preserved by move.
//! - `BRANCH-CALL-RECEIPT-ACCEPTANCE-REFUSAL@v2`: Condition: `deps.members.get(&params.identifier)` yields `Some(member)` with `member.declaration.identifier() == params.identifier`, `payload.envelope` is `HashingInvocationEnvelope::Fresh(ref input)`, and `accept_hashing_forms(&HashingAcceptanceDeps, HashingAcceptanceParams { member_declaration: member.declaration.clone(), stage_params: params.plan_params.clone() }, HashingAcceptancePayload { input_form: input.form() })` returns `Err(composition_refusal)`.
//!   Decision: inside the `"hashing_port.call"` `tracing` span carrying `(run_key, stage_id, member_id)`, exhaustively matches `(params.plan_params.operation_kind(), input.form(), composition_refusal)` to select `HashingReceiptSlot::InputSlot(slot)` with that slot's present `HashingSlotForm` whenever `composition_refusal` names a present input slot (`CommitmentSchemeMismatch { slot: Some(slot), .. }`, `UnacceptedCodecKind { slot: Some(slot), .. }`, `UnacceptedByteInputRole { slot, .. }`, `ByteInputRoleMismatch { slot, .. }`, `FormBoundOutOfRange { slot: Some(slot), .. }`, `SliceRangeExceedsStageLimit` on `SliceRange`, `UnsupportedRootFormForSliceVerification` on `ExpectedRoot`, `UnexpectedVerificationSecret` on `VerificationSecret`, `ExpectedRootSliceMismatch` on `CandidateSlice`, or `InvalidCustodyChallengeSlotPhase { slot, .. }`) and `HashingReceiptSlot::StageInputEnvelope(params.plan_params.operation_kind())` with `HashingSlotForm::StageInput(input_form)` otherwise.
//!   Extracts unconsumed `SingleUseWrapper` inputs by move via `payload.into_unconsumed_single_use_wrappers()`, constructs `HashingRecoverableRefusalDetail::ReceiptForm { slot, expected_form: None, received_form }` ahead of port invocation, and emits a secret-free structured `tracing::warn!` outcome event recording `duration_micros` and concrete-independent failure metadata.
//!   Dependency: `HashingInput::form`, `accept_hashing_forms`, `HashingStagePlanParams::operation_kind`, `HashingPortPayload::into_unconsumed_single_use_wrappers`, `HashingError::new`, `tracing::info_span!`, `tracing::warn!`.
//!   Outcome: emits the structured `tracing::warn!` failure event inside `"hashing_port.call"` (verified in `#[cfg(test)]` exclusively via `telemetry_capture::capture::arm`) and returns `Err(HashingError)` with `HashingDisposition::ValueRefusal`, `HashingRefusalDetail::ReceiptFormRefusal { slot, expected_form: None, received_form }`, and all unconsumed `SingleUseWrapper` inputs preserved by move without invoking `IHashingPort::invoke`.
//! - `BRANCH-CALL-RESUME-BY-KEY-PORT-REFUSAL-OR-FAIL-CLOSED@v2`: Condition: `deps.members.get(&params.identifier)` yields `Some(member)` with `member.declaration.identifier() == params.identifier`, and `payload.envelope` is `HashingInvocationEnvelope::ResumeByKey` (`!payload.kind().admits_in_process_hashing()`).
//!   Decision: inside the `"hashing_port.call"` `tracing` span carrying `(run_key, stage_id, member_id)`, records `operation = params.operation_kind()` and delegates `(params.into_port_params(), payload)` to `member.port.invoke(...)` so a conforming concrete surfaces its typed opaque member error under `ValueRefusal`; if a non-conforming `IHashingPort` implementation returns `Ok(unexpected_output)` despite `HashingEffectProfile::PureInProcessDeterministic` admitting zero key-only resume output form, constructs fail-closed `HashingRecoverableRefusalDetail::ReceiptForm { slot: HashingReceiptSlot::StageOutputEnvelope(operation), expected_form: None, received_form: HashingSlotForm::StageOutput(unexpected_output.form()) }` under `ValueRefusal` before returning unverified products, and emits a secret-free structured `tracing::warn!` outcome event recording `duration_micros` and concrete-independent failure metadata on either failure path.
//!   Dependency: `HashingPortPayload::kind`, `HashingInvocationKind::admits_in_process_hashing`, `HashingCallParams::operation_kind`, `HashingCallParams::into_port_params`, `IHashingPort::invoke`, `HashingOutput::form`, `HashingError::new`, `tracing::info_span!`, `tracing::warn!`.
//!   Outcome: emits the structured `tracing::warn!` failure event inside `"hashing_port.call"` (verified in `#[cfg(test)]` exclusively via `telemetry_capture::capture::arm`) and propagates the member's `Err(HashingError)` unchanged (preserving opaque member-source downcasting) or returns fail-closed `Err(HashingError)` (`ValueRefusal`, `ReceiptFormRefusal` on `StageOutputEnvelope(operation)` with `expected_form: None`).
//! - `BRANCH-CALL-MEMBER-ERROR-SURFACED@v2`: Condition: `deps.members.get(&params.identifier)` yields `Some(member)` with `member.declaration.identifier() == params.identifier`, `payload.envelope` is `HashingInvocationEnvelope::Fresh(_)` whose `input.form()` passes `accept_hashing_forms` yielding `Ok(expected_output_form)`, and `member.port.invoke(params.into_port_params(), payload)` returns `Err(member_error)`.
//!   Decision: inside the `"hashing_port.call"` `tracing` span carrying `(run_key, stage_id, member_id)`, emits a secret-free structured `tracing::warn!` outcome event recording `duration_micros` and concrete-independent failure metadata without reading raw secret bytes or dumping opaque member-error strings, and surfaces `member_error` unchanged without re-wrapping, altering its `HashingDisposition`, erasing its opaque `MemberSource` or `RefusalDetail`, or modifying its unconsumed `SingleUseWrapper` recovery vector.
//!   Dependency: `HashingInput::form`, `accept_hashing_forms`, `HashingCallParams::into_port_params`, `IHashingPort::invoke`, `HashingError::disposition`, `HashingError::cause`, `HashingError::member_identifier`, `HashingError::refusal_detail`, `HashingError::unconsumed_single_use_inputs`, `tracing::info_span!`, `tracing::warn!`.
//!   Outcome: emits the structured `tracing::warn!` failure event inside `"hashing_port.call"` (verified in `#[cfg(test)]` exclusively via `telemetry_capture::capture::arm`) and returns `Err(member_error)` intact.
//! - `BRANCH-CALL-OUTPUT-FORM-MISMATCH-REFUSAL@v2`: Condition: `deps.members.get(&params.identifier)` yields `Some(member)` with `member.declaration.identifier() == params.identifier`, `payload.envelope` is `HashingInvocationEnvelope::Fresh(_)` whose `input.form()` passes `accept_hashing_forms` yielding `Ok(expected_output_form)`, and `member.port.invoke(params.into_port_params(), payload)` returns `Ok(output)` with `output.form() != expected_output_form`.
//!   Decision: inside the `"hashing_port.call"` `tracing` span carrying `(run_key, stage_id, member_id)`, rejects emitted products whose `HashingOutputForm` diverges from `expected_output_form` by constructing `HashingRecoverableRefusalDetail::ReceiptForm { slot: HashingReceiptSlot::StageOutputEnvelope(expected_output_form.operation_kind()), expected_form: Some(HashingSlotForm::StageOutput(expected_output_form)), received_form: HashingSlotForm::StageOutput(output.form()) }` under `ValueRefusal` with empty `unconsumed_single_use_inputs`, and emits a secret-free structured `tracing::warn!` outcome event recording `duration_micros` and concrete-independent failure metadata.
//!   Dependency: `HashingInput::form`, `accept_hashing_forms`, `HashingCallParams::into_port_params`, `IHashingPort::invoke`, `HashingOutput::form`, `HashingOutputForm::operation_kind`, `HashingError::new`, `tracing::info_span!`, `tracing::warn!`.
//!   Outcome: emits the structured `tracing::warn!` failure event inside `"hashing_port.call"` (verified in `#[cfg(test)]` exclusively via `telemetry_capture::capture::arm`) and returns `Err(HashingError)` (`ValueRefusal`, `ReceiptFormRefusal` on `StageOutputEnvelope` carrying `expected_form: Some(StageOutput(expected_output_form))` and `received_form: StageOutput(output.form())`).
//! - `BRANCH-CALL-DISPATCH-SUCCESS@v2`: Condition: `deps.members.get(&params.identifier)` yields `Some(member)` with `member.declaration.identifier() == params.identifier`, `payload.envelope` is `HashingInvocationEnvelope::Fresh(_)` whose `input.form()` passes `accept_hashing_forms` yielding `Ok(expected_output_form)`, and `member.port.invoke(params.into_port_params(), payload)` returns `Ok(output)` with `output.form() == expected_output_form`.
//!   Decision: inside the `"hashing_port.call"` `tracing` span carrying `(run_key, stage_id, member_id)`, confirms exact `output.form() == expected_output_form` agreement, emits a secret-free structured `tracing::info!` completion event recording `duration_micros` and closed output form-descriptor metadata, and returns the emitted boundary product directly.
//!   Dependency: `HashingInput::form`, `accept_hashing_forms`, `HashingCallParams::into_port_params`, `IHashingPort::invoke`, `HashingOutput::form`, `HashingOutputForm::operation_kind`, `HashingSlotForm::kind_name`, `tracing::info_span!`, `tracing::info!`.
//!   Outcome: emits the structured `tracing::info!` completion event inside `"hashing_port.call"` (verified in `#[cfg(test)]` exclusively via `telemetry_capture::capture::arm`) and returns `Ok(output)`.
//!
//! Branches (`HashingProducerContractCheck`, `HashingConsumerContractCheck`, and `HashingConsumerRegressionExpectation` `name` and `wire_code`, `#[cfg(any(test, feature = "test-support"))]`):
//! - `BRANCH-CONTRACT-CHECK-SPELLING-AND-WIRE-CODE`: Condition: `self` is any closed variant of `HashingProducerContractCheck`, `HashingConsumerContractCheck`, or `HashingConsumerRegressionExpectation`.
//!   Decision: exhaustive `match` maps each variant to its distinct canonical snake-case `&'static str` spelling (`name`) or distinct nonzero `u8` discriminant (`wire_code`, reserving `0_u8`).
//!   Dependency: none.
//!   Outcome: returns the variant's canonical `&'static str` spelling or nonzero `u8` wire code.
//!
//! Branches (`run_hashing_producer_contract`, `#[cfg(any(test, feature = "test-support"))]`):
//! - `BRANCH-PRODUCER-CONTRACT-ZERO-CASE-BUDGET-REFUSED`: Condition: `params.generated_cases_per_operation == 0`.
//!   Decision: refuses a zero-case generation budget ahead of executing regression or seeded `proptest` suites so producer contract verification never passes vacuously.
//!   Dependency: none.
//!   Outcome: returns `Err(HashingProducerContractError { failed_check: HashingProducerContractCheck::NoAcceptedOperationCovered, operation: HashingOperationKind::CommitMerkle, detail })`.
//! - `BRANCH-PRODUCER-CONTRACT-REGRESSION-OR-OUTPUT-CONFORMANCE-FAILURE@v2`: Condition: `params.generated_cases_per_operation >= 1`, and any replayed `HashingProducerContractRegressionCase` or seeded `proptest` sample across accepted `CommitMerkle`, `ExtractVerifiedSlice` (covering leaf/EOF-aligned and non-leaf-aligned slices with `leading_leaf_prefix_bytes` and `trailing_leaf_suffix_bytes`), `VerifySliceProof`, `AnswerCustodyChallenge`, `AuditCustodyResponse`, `DigestBytes64`, or `ExpandXof` combinations returns `Err(HashingError)` from `call_hashing`, emits an output whose `HashingOutput::form()` disagrees with `accept_hashing_forms`, fails `decode_receipt` in [`protocol_products::merkle_commitment`] (including boundary-leaf witness checks and relational `expected_request` on `AuditPacket`) or [`crate::declaration`], executes zero accepted cases, or overflows checked `cases_verified` addition.
//!   Decision: shrinks any generated `proptest` failure to a minimal case (persisting via `FileFailurePersistence::SourceParallel("proptest-regressions")`) and halts immediately naming the failing `HashingProducerContractCheck` and `HashingOperationKind`.
//!   Dependency: `accept_hashing_forms`, `call_hashing`, `MerkleRootProduct::decode_receipt`, `MerkleOutboardProduct::decode_receipt`, `MerkleVerifiedSliceProduct::decode_receipt`, `MerkleCustodyChallengeProduct::decode_receipt`, single-family product `decode_receipt`, `proptest::test_runner::TestRunner::run`.
//!   Outcome: returns `Err(HashingProducerContractError { failed_check, operation, detail })`.
//! - `BRANCH-PRODUCER-CONTRACT-ALL-OUTPUTS-VERIFIED@v2`: Condition: `params.generated_cases_per_operation >= 1`, and every replayed regression case and seeded `proptest` sample across all accepted operations (including leaf/EOF-aligned and non-leaf-aligned `MerkleVerifiedSliceView` boundary-leaf witnesses) and form combinations succeeds through `call_hashing`, matches its computed `HashingOutputForm`, and passes its owning `decode_receipt` conformance check with at least one verified case.
//!   Decision: tallies verified producer cases across regression and seeded suites using checked integer addition (`usize::checked_add`).
//!   Dependency: `accept_hashing_forms`, `call_hashing`, `MerkleRootProduct::decode_receipt`, `MerkleOutboardProduct::decode_receipt`, `MerkleVerifiedSliceProduct::decode_receipt`, `MerkleCustodyChallengeProduct::decode_receipt`, single-family product `decode_receipt`, `proptest::test_runner::TestRunner::run`.
//!   Outcome: returns `Ok(HashingProducerContractSuccessReturn { cases_verified })`.
//!
//! Branches (`run_hashing_consumer_contract`, `#[cfg(any(test, feature = "test-support"))]`):
//! - `BRANCH-CONSUMER-CONTRACT-ZERO-CASE-BUDGET-REFUSED`: Condition: `params.generated_cases_per_check == 0`.
//!   Decision: refuses a zero-case generation budget ahead of executing regression or seeded `proptest` suites so consumer contract verification never passes vacuously.
//!   Dependency: none.
//!   Outcome: returns `Err(HashingConsumerContractError { failed_check: HashingConsumerContractCheck::ZeroConsumerCasesExecuted, operation: HashingOperationKind::CommitMerkle, detail })`.
//! - `BRANCH-CONSUMER-CONTRACT-REGRESSION-OR-GENERATED-FAILURE@v2`: Condition: `params.generated_cases_per_check >= 1`, and any replayed `HashingConsumerContractRegressionCase`, accepted multi-input or relational combination (across leaf/EOF-aligned and non-leaf-aligned slices), unaccepted closed descriptor variant or cross-slot mismatch, exact-bound acceptance or just-outside-bound refusal check, shrinking malformed-encoding sample (`arb_malformed_hashing_*`, `arb_malformed_merkle_*`, `arb_mismatched_merkle_custody_challenge_pair`), corrupted domain proof/root/secret/range/boundary-witness (`leading_leaf_prefix_bytes` or `trailing_leaf_suffix_bytes`) or `ResumeByKey` check, or single-use pre-effect recovery check violates its consumer contract assertion (or checked `cases_verified` addition overflows).
//!   Decision: shrinks any generated `proptest` failure to a minimal case (persisting via `FileFailurePersistence::SourceParallel("proptest-regressions")`) and halts immediately naming the failing `HashingConsumerContractCheck` and `HashingOperationKind`.
//!   Dependency: `accept_hashing_forms`, `call_hashing`, `IHashingPort::invoke`, `HashingError::disposition`, `HashingError::into_unconsumed_single_use_inputs`, `SingleUseWrapper::eq`, `proptest::test_runner::TestRunner::run`.
//!   Outcome: returns `Err(HashingConsumerContractError { failed_check, operation, detail })`.
//! - `BRANCH-CONSUMER-CONTRACT-ALL-CHECKS-VERIFIED@v2`: Condition: `params.generated_cases_per_check >= 1`, and every replayed regression case, accepted form and relational combination (across leaf/EOF-aligned and non-leaf-aligned slices), unaccepted closed descriptor variant refusal, declared-bound acceptance and just-outside-bound refusal, malformed/corrupted (including corrupted `leading_leaf_prefix_bytes` and `trailing_leaf_suffix_bytes`)/`ResumeByKey` `ValueRefusal`, and constant-time single-use wrapper recovery check passes across the member under test.
//!   Decision: tallies verified consumer checks across regression and seeded suites using checked integer addition (`usize::checked_add`).
//!   Dependency: `accept_hashing_forms`, `call_hashing`, `IHashingPort::invoke`, `HashingError::disposition`, `HashingError::into_unconsumed_single_use_inputs`, `SingleUseWrapper::eq`, `proptest::test_runner::TestRunner::run`.
//!   Outcome: returns `Ok(HashingConsumerContractSuccessReturn { cases_verified })`.

mod interface;
#[cfg(any(test, feature = "test-support"))]
mod mock;
#[cfg(any(test, feature = "test-support"))]
mod mock_consumer_bounds;
#[cfg(any(test, feature = "test-support"))]
mod mock_consumer_bounds_secret_and_slice;
#[cfg(any(test, feature = "test-support"))]
mod mock_consumer_corrupted_merkle;
#[cfg(any(test, feature = "test-support"))]
mod mock_consumer_malformed;
#[cfg(any(test, feature = "test-support"))]
mod mock_consumer_malformed_merkle;
#[cfg(any(test, feature = "test-support"))]
mod mock_consumer_runner;
#[cfg(any(test, feature = "test-support"))]
mod mock_consumer_unaccepted;
#[cfg(any(test, feature = "test-support"))]
mod mock_contract_builders;
#[cfg(any(test, feature = "test-support"))]
mod mock_contract_impls;
#[cfg(any(test, feature = "test-support"))]
mod mock_contract_interface;
#[cfg(any(test, feature = "test-support"))]
mod mock_producer_digest;
#[cfg(any(test, feature = "test-support"))]
mod mock_producer_merkle;
#[cfg(any(test, feature = "test-support"))]
mod mock_producer_runner;
mod receipt_projection;
mod telemetry;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_call_dispatch;
#[cfg(test)]
mod test_call_outcomes;
#[cfg(test)]
mod test_call_telemetry;
#[cfg(test)]
mod test_call_telemetry_outcomes;
#[cfg(test)]
mod test_consumer_contracts;
#[cfg(test)]
mod test_contracts;
#[cfg(test)]
mod test_reference_bao_tree;
#[cfg(test)]
mod test_reference_port;
#[cfg(test)]
mod test_reference_port_digest;
#[cfg(test)]
mod test_reference_port_streaming;
#[cfg(test)]
mod test_telemetry_harness;

use std::fmt::{Debug, Formatter};

use crate::acceptance::{
    HashingAcceptanceDeps, HashingAcceptanceParams, HashingAcceptancePayload, accept_hashing_forms,
};
use crate::declaration::{HashingIdentifier, HashingOperationKind};
use crate::error::{
    HashingError, HashingErrorConstructorParams, HashingErrorOrigin, HashingReceiptSlot,
    HashingRecoverableDisposition, HashingRecoverableRefusalDetail, HashingSlotForm,
};
use crate::port::{HashingInvocationEnvelope, HashingPortParams, HashingPortPayload};

use self::telemetry::{
    TelemetryTimer, build_hashing_call_span, emit_hashing_call_err_event,
    emit_hashing_call_ok_event,
};

pub use self::interface::{
    HashingCallDeps, HashingCallFn, HashingCallMember, HashingCallParams, HashingCallReturn,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock::{
    HashingCallDepsOverrides, HashingCallMemberOverrides, HashingCallParamsOverrides,
    build_hashing_call_deps, build_hashing_call_member, build_hashing_call_params,
    mock_call_hashing,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock_consumer_runner::run_hashing_consumer_contract;
#[cfg(any(test, feature = "test-support"))]
pub use self::mock_contract_builders::{
    HashingConsumerContractDepsOverrides, HashingConsumerContractErrorOverrides,
    HashingConsumerContractParamsOverrides, HashingConsumerContractPayloadOverrides,
    HashingConsumerContractRegressionCaseOverrides, HashingConsumerContractSuccessReturnOverrides,
    HashingProducerContractDepsOverrides, HashingProducerContractErrorOverrides,
    HashingProducerContractParamsOverrides, HashingProducerContractPayloadOverrides,
    HashingProducerContractRegressionCaseOverrides, HashingProducerContractSuccessReturnOverrides,
    build_hashing_consumer_contract_deps, build_hashing_consumer_contract_error,
    build_hashing_consumer_contract_params, build_hashing_consumer_contract_payload,
    build_hashing_consumer_contract_regression_case,
    build_hashing_consumer_contract_success_return, build_hashing_producer_contract_deps,
    build_hashing_producer_contract_error, build_hashing_producer_contract_params,
    build_hashing_producer_contract_payload, build_hashing_producer_contract_regression_case,
    build_hashing_producer_contract_success_return, mock_run_hashing_consumer_contract,
    mock_run_hashing_producer_contract,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock_contract_interface::{
    HashingConsumerContractCheck, HashingConsumerContractDeps, HashingConsumerContractError,
    HashingConsumerContractFn, HashingConsumerContractParams, HashingConsumerContractPayload,
    HashingConsumerContractRegressionCase, HashingConsumerContractReturn,
    HashingConsumerContractSuccessReturn, HashingConsumerRegressionExpectation,
    HashingProducerContractCheck, HashingProducerContractDeps, HashingProducerContractError,
    HashingProducerContractFn, HashingProducerContractParams, HashingProducerContractPayload,
    HashingProducerContractRegressionCase, HashingProducerContractReturn,
    HashingProducerContractSuccessReturn,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock_producer_runner::run_hashing_producer_contract;

impl Debug for HashingCallMember {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HashingCallMember")
            .field("declaration", &self.declaration)
            .finish()
    }
}

impl HashingCallParams {
    /// Returns the selected [`HashingIdentifier`] for this stage invocation.
    #[must_use]
    pub const fn identifier(&self) -> HashingIdentifier {
        self.identifier
    }

    /// Projects the [`HashingOperationKind`] selected by `self.plan_params`.
    #[must_use]
    pub const fn operation_kind(&self) -> HashingOperationKind {
        self.plan_params.operation_kind()
    }

    /// Consumes `self` and moves `plan_params` into [`HashingPortParams`] for [`crate::port::IHashingPort::invoke`].
    #[must_use]
    pub fn into_port_params(self) -> HashingPortParams {
        HashingPortParams {
            plan_params: self.plan_params,
        }
    }
}

fn execute_call_hashing(
    deps: &HashingCallDeps,
    params: HashingCallParams,
    payload: HashingPortPayload,
) -> HashingCallReturn {
    let Some(member) = deps
        .members
        .get(&params.identifier)
        .filter(|entry| entry.declaration.identifier() == params.identifier)
    else {
        return Err(HashingError::new(HashingErrorConstructorParams {
            origin: HashingErrorOrigin::PreEffectRefusal {
                disposition: HashingRecoverableDisposition::ValueRefusal,
                detail: HashingRecoverableRefusalDetail::UnselectedIdentifier {
                    identifier: params.identifier,
                },
                unconsumed_single_use_inputs: payload.into_unconsumed_single_use_wrappers(),
            },
        }));
    };

    let input_form = match (
        &payload.envelope,
        payload.kind().admits_in_process_hashing(),
    ) {
        (HashingInvocationEnvelope::Fresh(input), true) => input.form(),
        (HashingInvocationEnvelope::ResumeByKey, _)
        | (HashingInvocationEnvelope::Fresh(_), false) => {
            let operation = params.operation_kind();
            return match member.port.invoke(params.into_port_params(), payload) {
                Err(member_error) => Err(member_error),
                Ok(unexpected_output) => Err(HashingError::new(HashingErrorConstructorParams {
                    origin: HashingErrorOrigin::PreEffectRefusal {
                        disposition: HashingRecoverableDisposition::ValueRefusal,
                        detail: HashingRecoverableRefusalDetail::ReceiptForm {
                            slot: HashingReceiptSlot::StageOutputEnvelope(operation),
                            expected_form: None,
                            received_form: HashingSlotForm::StageOutput(unexpected_output.form()),
                        },
                        unconsumed_single_use_inputs: Vec::new(),
                    },
                })),
            };
        }
    };

    let expected_output_form = match accept_hashing_forms(
        &HashingAcceptanceDeps,
        HashingAcceptanceParams {
            member_declaration: member.declaration.clone(),
            stage_params: params.plan_params.clone(),
        },
        HashingAcceptancePayload { input_form },
    ) {
        Ok(output_form) => output_form,
        Err(composition_refusal) => {
            let target = receipt_projection::project_composition_refusal_target(
                params.plan_params.operation_kind(),
                input_form,
                composition_refusal,
            );
            return Err(HashingError::new(HashingErrorConstructorParams {
                origin: HashingErrorOrigin::PreEffectRefusal {
                    disposition: HashingRecoverableDisposition::ValueRefusal,
                    detail: HashingRecoverableRefusalDetail::ReceiptForm {
                        slot: target.slot,
                        expected_form: None,
                        received_form: target.received_form,
                    },
                    unconsumed_single_use_inputs: payload.into_unconsumed_single_use_wrappers(),
                },
            }));
        }
    };

    let output = member.port.invoke(params.into_port_params(), payload)?;

    if output.form() != expected_output_form {
        return Err(HashingError::new(HashingErrorConstructorParams {
            origin: HashingErrorOrigin::PreEffectRefusal {
                disposition: HashingRecoverableDisposition::ValueRefusal,
                detail: HashingRecoverableRefusalDetail::ReceiptForm {
                    slot: HashingReceiptSlot::StageOutputEnvelope(
                        expected_output_form.operation_kind(),
                    ),
                    expected_form: Some(HashingSlotForm::StageOutput(expected_output_form)),
                    received_form: HashingSlotForm::StageOutput(output.form()),
                },
                unconsumed_single_use_inputs: Vec::new(),
            },
        }));
    }

    Ok(output)
}

/// Dispatches one `hashing-port` invocation to the constructed [`crate::port::IHashingPort`] member registered under
/// `params.identifier` after receipt form verification via [`crate::acceptance::accept_hashing_forms`], executing
/// inside a `"hashing_port.call"` `tracing` span and emitting secret-free structured outcome telemetry.
///
/// # Examples
///
/// ```
/// // Covers: CR-02@v2, CR-11, BRANCH-CALL-DISPATCH-SUCCESS, BRANCH-CALL-UNSELECTED-MEMBER
/// // Contract: call_hashing dispatches accepted Fresh calls to the selected member returning Ok(output) and refuses unwired identifiers with ValueRefusal UnselectedIdentifier.
/// // Arrange: a CtMerkle stub port returning a PlaintextAbsent CommitMerkle root product, HashingCallDeps wiring CtMerkle alone, and CtMerkle and unwired Blake3Bao CommitMerkle calls.
/// // Act: invoke call_hashing for CtMerkle and for unwired Blake3Bao.
/// // Assert: CtMerkle returns Ok(CommitMerkle) matching PlaintextAbsent, and Blake3Bao returns Err(HashingError) equal to the whole expected ValueRefusal UnselectedIdentifier { Blake3Bao } error.
/// use std::collections::{BTreeMap, BTreeSet};
/// use std::sync::Arc;
/// use boundary_wrappers::idempotency_primitives::{
///     CORRELATION_ID_BYTE_LENGTH, IdempotencyScopeKind, STAGE_IDENTITY_DIGEST_BYTE_LENGTH,
///     StageIdempotencyKey, StageIdempotencyKeyConstructorParams,
/// };
/// use hashing_port::call::{HashingCallDeps, HashingCallMember, HashingCallParams, call_hashing};
/// use hashing_port::declaration::{
///     HashingByteInputForm, HashingByteInputProduct, HashingByteInputProductConstructorParams,
///     HashingByteInputRole, HashingByteInputView, HashingCrossSlotRelation,
///     HashingCustomizationMode, HashingIdentifier, HashingInput, HashingMemberDeclaration,
///     HashingMemberDeclarationConstructorParams, HashingOutput, HashingSecurityTier,
///     HashingStagePlanParams,
/// };
/// use hashing_port::error::{
///     HashingError, HashingErrorConstructorParams, HashingErrorOrigin,
///     HashingRecoverableDisposition, HashingRecoverableRefusalDetail,
/// };
/// use hashing_port::port::{
///     HashingInvocationEnvelope, HashingPortParams, HashingPortPayload, HashingPortReturn,
///     IHashingPort,
/// };
/// use protocol_products::merkle_commitment::{
///     CommitmentSchemeId, MerkleCodecKind, MerkleObjectRole, MerkleRootForm,
///     MerkleRootProduct, MerkleRootProductConstructorParams, MerkleRootView,
///     PlaintextRootDisclosureMode,
/// };
///
/// struct AbsentRootPort;
/// impl IHashingPort for AbsentRootPort {
///     fn invoke(&self, _params: HashingPortParams, _payload: HashingPortPayload) -> HashingPortReturn {
///         let Ok(root) = MerkleRootProduct::try_new(MerkleRootProductConstructorParams {
///             form: MerkleRootForm::PlaintextAbsent {
///                 codec_kind: MerkleCodecKind::FieldFrame,
///             },
///             view: MerkleRootView::PlaintextAbsent,
///         }) else {
///             unreachable!("valid PlaintextAbsent root")
///         };
///         Ok(HashingOutput::CommitMerkle { root, outboard: None })
///     }
/// }
///
/// // Arrange
/// let declaration = HashingMemberDeclaration::try_new(HashingMemberDeclarationConstructorParams {
///     identifier: HashingIdentifier::CtMerkle,
///     commitment_scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
///     security_tier: HashingSecurityTier::PostQuantumCategory5,
///     accepted_object_roles: BTreeSet::from([MerkleObjectRole::Plaintext]),
///     accepted_disclosure_modes: BTreeSet::from([PlaintextRootDisclosureMode::Absent]),
///     accepted_codec_kinds: BTreeSet::from([MerkleCodecKind::FieldFrame]),
///     accepted_byte_input_roles: BTreeSet::from([HashingByteInputRole::AsServedPlaintext]),
///     accepted_customization_modes: BTreeSet::from([HashingCustomizationMode::Uncustomized]),
///     cross_slot_relations: BTreeSet::from(HashingCrossSlotRelation::ALL),
///     max_public_input_bytes: 4_096,
///     max_secret_input_bytes: 64,
///     max_single_use_input_bytes: 64,
///     max_verified_slice_bytes: 4_096,
///     max_domain_tag_bytes: 64,
///     max_xof_output_bytes: 64,
///     max_secret_xof_output_bytes: 64,
/// })?;
/// let deps = HashingCallDeps {
///     members: BTreeMap::from([(
///         HashingIdentifier::CtMerkle,
///         HashingCallMember {
///             declaration,
///             port: Arc::new(AbsentRootPort),
///         },
///     )]),
/// };
/// let key = StageIdempotencyKey::try_new(StageIdempotencyKeyConstructorParams {
///     scope_kind: IdempotencyScopeKind::StageExecution,
///     correlation_id: [0x11_u8; CORRELATION_ID_BYTE_LENGTH],
///     stage_identity_digest: [0x22_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH],
///     issued_at_unix_millis: 1_700_000_000_000,
/// })?;
/// let plan_params = HashingStagePlanParams::CommitMerkle {
///     target_root_form: MerkleRootForm::PlaintextAbsent {
///         codec_kind: MerkleCodecKind::FieldFrame,
///     },
///     emit_outboard: false,
/// };
/// let make_payload = || -> Result<HashingPortPayload, Box<dyn std::error::Error>> {
///     let bytes = HashingByteInputProduct::try_new(HashingByteInputProductConstructorParams {
///         form: HashingByteInputForm {
///             input_role: HashingByteInputRole::AsServedPlaintext,
///             max_payload_bytes: 64,
///         },
///         view: HashingByteInputView {
///             input_role: HashingByteInputRole::AsServedPlaintext,
///             payload_bytes: b"chunk".to_vec(),
///         },
///     })?;
///     Ok(HashingPortPayload {
///         idempotency_key: key,
///         envelope: HashingInvocationEnvelope::Fresh(HashingInput::CommitMerkle {
///             payload_bytes: bytes,
///             verification_secret: None,
///         }),
///     })
/// };
///
/// // Act
/// let ok_out = call_hashing(
///     &deps,
///     HashingCallParams {
///         identifier: HashingIdentifier::CtMerkle,
///         plan_params: plan_params.clone(),
///     },
///     make_payload()?,
/// )?;
/// let unselected_err = call_hashing(
///     &deps,
///     HashingCallParams {
///         identifier: HashingIdentifier::Blake3Bao,
///         plan_params,
///     },
///     make_payload()?,
/// )
/// .expect_err("Blake3Bao is unwired");
///
/// // Assert
/// assert!(matches!(ok_out, HashingOutput::CommitMerkle { outboard: None, .. }));
/// assert_eq!(
///     unselected_err,
///     HashingError::new(HashingErrorConstructorParams {
///         origin: HashingErrorOrigin::PreEffectRefusal {
///             disposition: HashingRecoverableDisposition::ValueRefusal,
///             detail: HashingRecoverableRefusalDetail::UnselectedIdentifier {
///                 identifier: HashingIdentifier::Blake3Bao,
///             },
///             unconsumed_single_use_inputs: Vec::new(),
///         },
///     })
/// );
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub fn call_hashing(
    deps: &HashingCallDeps,
    params: HashingCallParams,
    payload: HashingPortPayload,
) -> HashingCallReturn {
    let span = build_hashing_call_span(&params, &payload);
    let _span_guard = span.entered();
    let timer = TelemetryTimer::start();
    let outcome = execute_call_hashing(deps, params, payload);
    let duration_micros = timer.elapsed_micros();
    match &outcome {
        Ok(output) => emit_hashing_call_ok_event(duration_micros, output),
        Err(error) => emit_hashing_call_err_event(duration_micros, error),
    }
    outcome
}
