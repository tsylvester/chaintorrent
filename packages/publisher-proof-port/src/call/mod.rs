//! Single `publisher-proof-port` family call entrypoint plus reusable producer and consumer contract test runners behind `test-support` over [`crate::declaration`], [`crate::error`], [`crate::port`], [`crate::acceptance`], [`boundary_wrappers::idempotency_primitives`], [`protocol_products::deployment_identity`], [`protocol_products::intent_and_voucher_forms`], and [`protocol_products::compatibility_suite`].
//!
//! This family-port call folder sits in `publisher-proof-port` with zero process-boundary dependencies and zero concrete, adapter, or vendor runtime dependencies.
//! It owns the sole invocation entrypoint `call_publisher_proof` into the `publisher-proof-port` family over `PublisherProofCallDeps` (`BTreeMap` keyed by `PublisherProofIdentifier`) so callers never receive an adapter handle directly (`PC-01`, `PC-02`, `PC-03`).
//! Every call runs inside a secret-free `tracing` span, looks up the selected member's validated declaration and dynamically dispatchable `IPublisherProofPort` handle, enforces pre-dispatch acceptance via `admit_publisher_proof_composition` from [`crate::acceptance`] ahead of port dispatch and receipt decoding (enforcing Sigstore provenance precedence over maintainer OAuth wherever provenance applies under `PC-01`/`PC-03` and explicit-publisher versus First Finder escrow authority posture separation under `PC-01`/`PC-02`), verifies that any returned `PublisherProofVerdictProduct` matches the accepted output form descriptor, propagates member errors unchanged with opaque-source downcasting intact, and returns `PublisherProofVerdictProduct` or `PublisherProofError` directly with zero per-function return wrapper.
//! Because `publisher-proof-port` is a non-irreversible verification family (`PublisherProofFinalityMode::NonIrreversible`, `PublisherProofCrashRepetitionPolicy::SafeIdempotentRetry`, zero `reconcile` surface) whose sole input slot (`PublisherProofInputSlot::Evidence`) carries cloneable secret-wrapped `PublisherProofEvidenceProduct` rather than a move-only single-use wrapper, `PublisherProofCallPayload` carries fresh evidence directly with zero `ResumeByKey` arm and zero single-use recovery slot.
//! Behind `#[cfg(any(test, feature = "test-support"))]`, this folder also owns builders, production-typed function mocks, and reusable `run_publisher_proof_producer_contract` and `run_publisher_proof_consumer_contract` runners that concrete adapter packages execute in their own test targets against `crate::declaration`'s seeded form builders and shrinking malformed-encoding generators.
//!
//! Requirements:
//! - `PC-01`
//! - `PC-02`
//! - `PC-03`
//!
//! Architectural surface and owned production types (zero production `Default` implementations, zero per-function return wrapper structs, zero shared prefix or suffix across any closed enum's variants, and zero concrete, adapter, or vendor types):
//! - Named signature, handle, and registry aliases preventing inline nested generics in signatures:
//!   - `PublisherProofCallReturn = PublisherProofPortReturn` (`Result<PublisherProofVerdictProduct, PublisherProofError>` from [`crate::port`], returning the verified non-secret `PublisherProofVerdictProduct` from [`crate::declaration`] or the concrete-independent `PublisherProofError` from [`crate::error`] directly with zero per-function return wrapper).
//!   - `PublisherProofCallFuture<'a> = PublisherProofPortFuture<'a>` (`std::pin::Pin<Box<dyn std::future::Future<Output = PublisherProofCallReturn> + Send + 'a>>` from [`crate::port`], sendable across async executors without holding any `!Send` lock or span guard across `.await`).
//!   - `PublisherProofPortHandle = std::sync::Arc<dyn IPublisherProofPort>` (thread-safe dynamically dispatchable port handle over [`crate::port`] so composition roots construct each member once and wire it into `PublisherProofCallDeps` without exposing concrete or adapter types).
//!   - `PublisherProofMemberRegistry = std::collections::BTreeMap<PublisherProofIdentifier, PublisherProofRegisteredMember>` (ordered `BTreeMap` keyed by `PublisherProofIdentifier` from [`crate::declaration`] for deterministic iteration with zero `HashMap`).
//!   - `CallPublisherProofFn = for<'a> fn(&'a PublisherProofCallDeps, PublisherProofCallParams, PublisherProofCallPayload) -> PublisherProofCallFuture<'a>`.
//!   - Primary family entrypoint: `call_publisher_proof<'a>(deps: &'a PublisherProofCallDeps, params: PublisherProofCallParams, payload: PublisherProofCallPayload) -> PublisherProofCallFuture<'a>`.
//! - Owned four-slot boundary types:
//!   - `PublisherProofRegisteredMember { pub declaration: PublisherProofMemberDeclaration, pub port: PublisherProofPortHandle }` (`Clone`, secret-free `Debug` rendering `declaration` and `"<dyn IPublisherProofPort>"`, `Send + Sync + 'static`):
//!     Pairs a member's validated `PublisherProofMemberDeclaration` from [`crate::declaration`] alongside its `PublisherProofPortHandle` inside one `PublisherProofMemberRegistry` entry.
//!     Rationale: pairing declaration and port in one registry value makes a declaration-less port or port-less declaration structurally unrepresentable, keeps `PublisherProofCallParams` confined to plan parameters, lets `call_publisher_proof` run `admit_publisher_proof_composition` ahead of port dispatch, and adds zero extra method to `IPublisherProofPort` so further members change only their own package, identifier, and composition-root wiring.
//!   - `PublisherProofCallDeps { pub members: PublisherProofMemberRegistry }` (`Clone`, `Debug`, `Send + Sync + 'static`, zero production `Default`):
//!     Holds exclusively the constructed dynamically dispatchable `IPublisherProofPort` handles and validated declarations keyed by `PublisherProofIdentifier`, carrying zero uncalled collaborator handles and zero concrete or adapter types.
//!   - `PublisherProofCallParams { pub identifier: PublisherProofIdentifier, pub plan_params: PublisherProofPlanParams }` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, `Send + Sync + 'static`, zero production `Default`):
//!     Selects the family member from [`crate::declaration`] alongside the admitted stage's pre-validated `PublisherProofPlanParams` binding `proof_purpose`, `authority_posture`, `principal_form`, `provenance_availability`, `minimum_proof_class`, and `max_proof_validity_window_seconds`.
//!   - `PublisherProofCallPayload { pub idempotency_key: ExecutionStageIdempotencyKey, pub evidence: PublisherProofEvidenceProduct }` (`Clone`, secret-free `Debug` rendering non-secret execution-key metadata and `evidence.form_descriptor()` alone, `Send + Sync + 'static`, zero `Copy`, zero production `Default`; `PartialEq` and `Eq` strictly behind `#[cfg(any(test, feature = "test-support"))]`):
//!     Carries `ExecutionStageIdempotencyKey` from [`boundary_wrappers::idempotency_primitives`] (making `IdempotencyScopeKind::SagaRun` structurally unrepresentable) and fresh secret-wrapped `PublisherProofEvidenceProduct` from [`crate::declaration`] for `PublisherProofInputSlot::Evidence`, with zero `ResumeByKey` arm and zero single-use recovery slot.
//! - Direct instrumentation and cancel-safe execution posture:
//!   - `call_publisher_proof` instruments every invocation through the workspace's direct `tracing` facade inside a `"publisher_proof.call"` span carrying the run key (`correlation_id`), stage identifier (`stage_identity_digest`), `scope_kind`, `issued_at_unix_millis`, `member_identifier`, `evidence_form`, `proof_purpose`, and `authority_posture` rendered as non-secret hex / canonical `.name()` / `.variant_name()` spellings (zero raw OAuth token bytes, zero `Debug`-as-name values, zero OS clock reads inside this port package so duration measurement belongs strictly to the composition root's collector), and every error or refusal outcome emits a structured event inside that span carrying `disposition` and, where present, its refusal detail rendered as identifiers and form descriptors.
//!   - Synchronous checks and structured outcome events run inside `span.in_scope(...)` with zero `tracing::span::Entered` guard held across `.await`, keeping `PublisherProofCallFuture` `Send` and cancel-safe so dropping a pending future leaves zero irreversible side effect and zero store custody.
//! - Behind `#[cfg(any(test, feature = "test-support"))]`:
//!   - Reusable contract-runner signature aliases and entrypoints:
//!     - `PublisherProofContractReturn = Result<PublisherProofContractSuccessReturn, PublisherProofContractError>`.
//!     - `PublisherProofContractFuture<'a> = std::pin::Pin<Box<dyn std::future::Future<Output = PublisherProofContractReturn> + Send + 'a>>`.
//!     - `RunPublisherProofProducerContractFn = for<'a> fn(&'a PublisherProofContractDeps, PublisherProofProducerContractParams, PublisherProofContractPayload) -> PublisherProofContractFuture<'a>`.
//!     - `run_publisher_proof_producer_contract<'a>(deps: &'a PublisherProofContractDeps, params: PublisherProofProducerContractParams, payload: PublisherProofContractPayload) -> PublisherProofContractFuture<'a>`: exercises every accepted form in the target member's `PublisherProofMemberDeclaration` over persisted valid regressions (replayed ahead of generated cases) and deterministic seeded samples from `arb_publisher_proof_evidence_product_for_form` in [`crate::declaration`], verifying that every emitted `PublisherProofVerdictProduct` passes `decode_receipt` under `accepted.verdict_form`, preserves inherited fields (`purpose`, `authority_posture`, `proof_class`, `claimant_principal`, `package_namespace`, `package_name`, `upstream_attestation_presence`), obeys `accepted.effective_max_proof_validity_window_seconds`, and deterministically re-encodes byte-for-byte via `PublisherProofVerdictProduct::try_new` (`PC-01`, `PC-02`, `PC-03`).
//!     - `RunPublisherProofConsumerContractFn = for<'a> fn(&'a PublisherProofContractDeps, PublisherProofConsumerContractParams, PublisherProofContractPayload) -> PublisherProofContractFuture<'a>`.
//!     - `run_publisher_proof_consumer_contract<'a>(deps: &'a PublisherProofContractDeps, params: PublisherProofConsumerContractParams, payload: PublisherProofContractPayload) -> PublisherProofContractFuture<'a>`: exercises every accepted form (including declared bounds `MIN_PROOF_VALIDITY_WINDOW_SECONDS` and `max_supported_validity_window_seconds`), every unaccepted variant in `ALL_EVIDENCE_FORM_DESCRIPTORS` plus cross-purpose/posture (`PC-01`, `PC-02`), cross-principal, below-minimum-strength, and weaker-OAuth-while-provenance-available (`PC-01`, `PC-03`) combinations (both through `call_publisher_proof` and directly against `IPublisherProofPort::verify_proof`), just-outside-declared-bound validity windows, and persisted malformed regressions (replayed ahead of generated cases) plus shrinking malformed evidence samples from `arb_malformed_publisher_proof_evidence_product` in [`crate::declaration`], proving every refusal carries `PublisherProofDisposition::ValueRefusal`.
//!   - Closed contract-check identifier `PublisherProofContractCheck` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, zero shared prefix or suffix across variants):
//!     Enumerates `ProducerAcceptedFormVerdict`, `ProducerVerdictReencodeDeterminism`, `ConsumerAcceptedFormSuccess`, `ConsumerUnacceptedFormRefusal`, `ConsumerDeclaredBoundAdmitted`, `ConsumerOutOfBoundRefused`, and `ConsumerMalformedEncodingRefusal`, exposing `ALL` in strictly ascending `Ord` and nonzero `wire_code` order (`1_u8..=7_u8`), total lowercase snake-case `const fn name(self) -> &'static str`, and distinct nonzero `const fn wire_code(self) -> u8`.
//!   - Owned contract-runner four-slot structs (zero production `Default`, zero inline tuples):
//!     - `PublisherProofContractDeps { pub call_deps: PublisherProofCallDeps }` (`Clone`, `Debug`, `Send + Sync + 'static`).
//!     - `PublisherProofProducerContractParams { pub identifier: PublisherProofIdentifier, pub samples_per_form: u32, pub seed: [u8; 32] }` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`).
//!     - `PublisherProofConsumerContractParams { pub identifier: PublisherProofIdentifier, pub samples_per_form: u32, pub malformed_samples_per_form: u32, pub seed: [u8; 32] }` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`).
//!     - `PublisherProofContractPayload { pub idempotency_key: ExecutionStageIdempotencyKey, pub persisted_valid_regressions: Vec<PublisherProofEvidenceProduct>, pub persisted_malformed_regressions: Vec<PublisherProofEvidenceProduct> }` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Send + Sync + 'static`).
//!     - `PublisherProofContractSuccessReturn { pub identifier: PublisherProofIdentifier, pub cases_verified: usize, pub forms_verified: usize }` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`).
//!   - Contract-runner failure error `PublisherProofContractError` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`, zero `Arc`/`Rc`, zero raw secret bytes, zero shared prefix or suffix across variants):
//!     - Setup and registration failures: `InvalidSampleCount { check: PublisherProofContractCheck, requested_samples: u32 }` and `MemberNotRegistered { identifier: PublisherProofIdentifier }`.
//!     - Producer and accepted-form failures: `AcceptedFormRejected { check: PublisherProofContractCheck, evidence_form: PublisherProofEvidenceFormDescriptor, disposition: PublisherProofDisposition }`, `VerdictDecodeFailed { check: PublisherProofContractCheck, expected_form: PublisherProofVerdictFormDescriptor, error: PublisherProofDeclarationError }`, `VerdictInvariantViolation { check: PublisherProofContractCheck, expected_form: PublisherProofVerdictFormDescriptor }`, and `NonDeterministicVerdictReencode { check: PublisherProofContractCheck, verdict_form: PublisherProofVerdictFormDescriptor }`.
//!     - Consumer refusal and malformed-encoding failures: `UnacceptedFormAdmitted { check: PublisherProofContractCheck, evidence_form: PublisherProofEvidenceFormDescriptor }`, `UnexpectedRefusalDisposition { check: PublisherProofContractCheck, evidence_form: PublisherProofEvidenceFormDescriptor, expected_disposition: PublisherProofDisposition, actual_disposition: PublisherProofDisposition }`, and `MalformedEvidenceAdmitted { check: PublisherProofContractCheck, evidence_form: PublisherProofEvidenceFormDescriptor }`.
//!   - Owned-object `<Type>Overrides` (`#[derive(Default)]`) and `build_<type>` builders for every owned struct (zero enum builders on sum enums, zero mock variant on `PublisherProofIdentifier`, and zero cross-reference to `crate::port_substitute` to preserve acyclicity):
//!     `PublisherProofRegisteredMemberOverrides` with `build_publisher_proof_registered_member(port: PublisherProofPortHandle, overrides: PublisherProofRegisteredMemberOverrides)` (handed `port` ahead of `overrides`), `PublisherProofCallDepsOverrides` (`build_publisher_proof_call_deps`), `PublisherProofCallParamsOverrides` (`build_publisher_proof_call_params`), `PublisherProofCallPayloadOverrides` (`build_publisher_proof_call_payload`), `PublisherProofContractDepsOverrides` (`build_publisher_proof_contract_deps`), `PublisherProofProducerContractParamsOverrides` (`build_publisher_proof_producer_contract_params`), `PublisherProofConsumerContractParamsOverrides` (`build_publisher_proof_consumer_contract_params`), `PublisherProofContractPayloadOverrides` (`build_publisher_proof_contract_payload`), and `PublisherProofContractSuccessReturnOverrides` (`build_publisher_proof_contract_success_return`).
//!   - Production-typed function mocks matching each `Fn` alias identically with zero extra parameters:
//!     `mock_call_publisher_proof` (returning `Ok(build_publisher_proof_verdict_product(Default::default()))`), `mock_run_publisher_proof_producer_contract` (returning `Ok(build_publisher_proof_contract_success_return(Default::default()))`), and `mock_run_publisher_proof_consumer_contract` (returning `Ok(build_publisher_proof_contract_success_return(Default::default()))`).
//!
//! Branches (`call_publisher_proof` — registry lookup, declaration-key alignment, and `admit_publisher_proof_composition` run ahead of `IPublisherProofPort::verify_proof` so inadmissible members, strength violations, posture mismatches, and undeclared forms fail closed ahead of outside-service I/O and receipt decoding):
//! - `BRANCH-CALL-UNSELECTED-IDENTIFIER`: Condition: `deps.members.get(&params.identifier)` returns `None`.
//!   Decision: refuses invocation for any member identifier absent from `deps.members` without invoking any port. Dependency: `BTreeMap::get` and `tracing`.
//!   Outcome: emits a secret-free refusal event in `"publisher_proof.call"` and returns `Err(PublisherProofError::from_refusal_detail(PublisherProofRefusalErrorParams { disposition: PublisherProofDisposition::ValueRefusal, member_identifier: None, detail: PublisherProofRefusalDetail::UnselectedIdentifier { identifier: params.identifier } }))`.
//! - `BRANCH-CALL-DECLARATION-KEY-MISMATCH`: Condition: `deps.members.get(&params.identifier)` returns `Some(member)` where `member.declaration.identifier() != params.identifier`.
//!   Decision: fails closed when a registered member's declaration identifier disagrees with its `BTreeMap` key rather than dispatching a mismatched adapter. Dependency: `PublisherProofMemberDeclaration::identifier` from [`crate::declaration`] and `tracing`.
//!   Outcome: emits a secret-free refusal event in `"publisher_proof.call"` and returns `Err(PublisherProofError::from_refusal_detail(PublisherProofRefusalErrorParams { disposition: PublisherProofDisposition::ValueRefusal, member_identifier: Some(params.identifier), detail: PublisherProofRefusalDetail::UnselectedIdentifier { identifier: params.identifier } }))`.
//! - `BRANCH-CALL-ACCEPTANCE-BELOW-MINIMUM-STRENGTH`: Condition: `admit_publisher_proof_composition` returns `Err(PublisherProofCompositionRefusal::MemberBelowMinimumStrength { member, member_proof_class, minimum_proof_class })`.
//!   Decision: exhaustive `match` over `PublisherProofCompositionRefusal` refuses any member whose proof class ranks below the plan's minimum required strength ahead of port dispatch (`PC-01`, `PC-03`). Dependency: `admit_publisher_proof_composition` from [`crate::acceptance`] and `tracing`.
//!   Outcome: emits a secret-free refusal event and returns `Err(PublisherProofError::from_refusal_detail(PublisherProofRefusalErrorParams { disposition: PublisherProofDisposition::ValueRefusal, member_identifier: Some(member), detail: PublisherProofRefusalDetail::InsufficientProofStrength { minimum_proof_class, presented_proof_class: member_proof_class } }))`.
//! - `BRANCH-CALL-ACCEPTANCE-PROVENANCE-REQUIRED`: Condition: `admit_publisher_proof_composition` returns `Err(PublisherProofCompositionRefusal::WeakerFallbackWhileProvenanceAvailable { member, provenance_availability })`.
//!   Decision: exhaustive `match` enforces Sigstore provenance precedence so weaker maintainer OAuth fallback never launders over an available provenance proof (`PC-01`, `PC-03`). Dependency: `admit_publisher_proof_composition` from [`crate::acceptance`] and `tracing`.
//!   Outcome: emits a secret-free refusal event and returns `Err(PublisherProofError::from_refusal_detail(PublisherProofRefusalErrorParams { disposition: PublisherProofDisposition::ValueRefusal, member_identifier: Some(member), detail: PublisherProofRefusalDetail::ProvenanceRequired { availability: provenance_availability, presented_identifier: member } }))`.
//! - `BRANCH-CALL-ACCEPTANCE-VALIDITY-WINDOW-EXCEEDS-LIMIT`: Condition: `admit_publisher_proof_composition` returns `Err(PublisherProofCompositionRefusal::ValidityWindowExceedsMemberLimit { member, requested_seconds, member_max_seconds })`.
//!   Decision: exhaustive `match` fails closed without silent clamping when the stage plan requests a verdict freshness window above the member's declared limit (`PC-03`). Dependency: `admit_publisher_proof_composition` from [`crate::acceptance`] and `tracing`.
//!   Outcome: emits a secret-free refusal event and returns `Err(PublisherProofError::from_refusal_detail(PublisherProofRefusalErrorParams { disposition: PublisherProofDisposition::ValueRefusal, member_identifier: Some(member), detail: PublisherProofRefusalDetail::Declaration(PublisherProofDeclarationError::ValidityWindowOutOfBounds { actual_seconds: requested_seconds, min_seconds: MIN_PROOF_VALIDITY_WINDOW_SECONDS, max_seconds: member_max_seconds }) }))`.
//! - `BRANCH-CALL-ACCEPTANCE-PROOF-CLASS-MISMATCH`: Condition: `admit_publisher_proof_composition` returns `Err(PublisherProofCompositionRefusal::EvidenceProofClassMismatch { slot: _, member, expected_proof_class, actual_proof_class })`.
//!   Decision: exhaustive `match` refuses cross-proof-class evidence routed to the wrong member ahead of port dispatch and receipt decoding (`PC-01`, `PC-03`). Dependency: `admit_publisher_proof_composition` from [`crate::acceptance`] and `tracing`.
//!   Outcome: emits a secret-free refusal event and returns `Err(PublisherProofError::from_refusal_detail(PublisherProofRefusalErrorParams { disposition: PublisherProofDisposition::ValueRefusal, member_identifier: Some(member), detail: PublisherProofRefusalDetail::Declaration(PublisherProofDeclarationError::ProofClassMismatch { expected_class: expected_proof_class, actual_class: actual_proof_class }) }))`.
//! - `BRANCH-CALL-ACCEPTANCE-AUTHORITY-POSTURE-MISMATCH`: Condition: `admit_publisher_proof_composition` returns `Err(PublisherProofCompositionRefusal::EvidencePurposeMismatch { slot: _, expected_purpose, actual_purpose: _, expected_authority_posture, actual_authority_posture })`.
//!   Decision: exhaustive `match` enforces separation between `ExplicitPublisher` (`PC-01`) and `FirstFinderEscrow` (`PC-02`, `PC-03`) ahead of port dispatch so escrow evidence never authorizes explicit publishing. Dependency: `admit_publisher_proof_composition` from [`crate::acceptance`] and `tracing`.
//!   Outcome: emits a secret-free refusal event and returns `Err(PublisherProofError::from_refusal_detail(PublisherProofRefusalErrorParams { disposition: PublisherProofDisposition::ValueRefusal, member_identifier: Some(params.identifier), detail: PublisherProofRefusalDetail::AuthorityPostureMismatch { purpose: expected_purpose, expected_posture: expected_authority_posture, actual_posture: actual_authority_posture } }))`.
//! - `BRANCH-CALL-ACCEPTANCE-PRINCIPAL-FORM-MISMATCH`: Condition: `admit_publisher_proof_composition` returns `Err(PublisherProofCompositionRefusal::EvidencePrincipalFormMismatch { slot: _, expected_principal_form, actual_principal_form })`.
//!   Decision: exhaustive `match` refuses cross-chain `EvmBytes20` versus `ProtocolBytes64` principal-width disagreement ahead of port dispatch (`PC-01`, `PC-03`). Dependency: `admit_publisher_proof_composition` from [`crate::acceptance`] and `tracing`.
//!   Outcome: emits a secret-free refusal event and returns `Err(PublisherProofError::from_refusal_detail(PublisherProofRefusalErrorParams { disposition: PublisherProofDisposition::ValueRefusal, member_identifier: Some(params.identifier), detail: PublisherProofRefusalDetail::Declaration(PublisherProofDeclarationError::PrincipalFormMismatch { expected_form: expected_principal_form, actual_form: actual_principal_form }) }))`.
//! - `BRANCH-CALL-ACCEPTANCE-UNDECLARED-EVIDENCE-FORM`: Condition: `admit_publisher_proof_composition` returns `Err(PublisherProofCompositionRefusal::UndeclaredEvidenceForm { slot, member, evidence_form })`.
//!   Decision: exhaustive `match` fails closed when the member declaration omits `evidence_form`, selecting the member's declared accepted evidence form via `member.declaration.accepted_evidence_forms().iter().next().copied()` (failing closed with `Declaration(EmptyDeclaredFormSet)` without `unwrap`/`expect` if empty). Dependency: `admit_publisher_proof_composition` from [`crate::acceptance`], `PublisherProofMemberDeclaration::accepted_evidence_forms` from [`crate::declaration`], and `tracing`.
//!   Outcome: emits a secret-free refusal event and returns `Err(PublisherProofError::from_refusal_detail(PublisherProofRefusalErrorParams { disposition: PublisherProofDisposition::ValueRefusal, member_identifier: Some(member), detail: PublisherProofRefusalDetail::ReceiptFormRefusal { expected_slot: slot, expected_form, actual_form: evidence_form } }))`.
//! - `BRANCH-CALL-PORT-ERROR-PROPAGATED`: Condition: `admit_publisher_proof_composition` returns `Ok(_)` and `member.port.verify_proof(PublisherProofPortParams { plan_params: params.plan_params }, PublisherProofPortPayload { idempotency_key: payload.idempotency_key, evidence: payload.evidence }).await` returns `Err(error)`.
//!   Decision: emits a secret-free error event inside `"publisher_proof.call"` carrying `error.disposition().name()`, `error.recovery_action().name()`, `error.cause_kind().name()`, and any `error.refusal_detail()` rendered as identifiers and form descriptors without holding any span guard across `.await`, and surfaces `error` unchanged so opaque member sources remain downcastable by reference (`PC-01`, `PC-02`, `PC-03`). Dependency: `IPublisherProofPort::verify_proof` from [`crate::port`], `PublisherProofError` accessors from [`crate::error`], and `tracing`.
//!   Outcome: returns `Err(error)` intact.
//! - `BRANCH-CALL-EMITTED-VERDICT-FORM-MISMATCH`: Condition: `member.port.verify_proof(...).await` returns `Ok(verdict)` where `verdict.form_descriptor() != accepted.verdict_form`.
//!   Decision: fails closed ahead of returning to the caller when the port emits a verdict form disagreeing with the accepted output form descriptor (`PC-01`, `PC-02`, `PC-03`). Dependency: `IPublisherProofPort::verify_proof` from [`crate::port`], `PublisherProofVerdictProduct::form_descriptor` from [`crate::declaration`], and `tracing`.
//!   Outcome: emits a secret-free refusal event in `"publisher_proof.call"` and returns `Err(PublisherProofError::from_refusal_detail(PublisherProofRefusalErrorParams { disposition: PublisherProofDisposition::ValueRefusal, member_identifier: Some(params.identifier), detail: PublisherProofRefusalDetail::EmittedVerdictFormMismatch { expected_form: accepted.verdict_form, actual_form: verdict.form_descriptor() } }))`.
//! - `BRANCH-CALL-VERIFIED-VERDICT-RETURNED`: Condition: `member.port.verify_proof(...).await` returns `Ok(verdict)` where `verdict.form_descriptor() == accepted.verdict_form`.
//!   Decision: emits a secret-free success event inside `"publisher_proof.call"` carrying `member_identifier`, `evidence_form`, `verdict_form`, and `proof_class` canonical spellings, and returns the verified non-secret `PublisherProofVerdictProduct` directly (`PC-01`, `PC-02`, `PC-03`). Dependency: `IPublisherProofPort::verify_proof` from [`crate::port`], `PublisherProofVerdictProduct::form_descriptor` from [`crate::declaration`], and `tracing`.
//!   Outcome: returns `Ok(verdict)`.
//!
//! Branches (`PublisherProofRegisteredMember::fmt` and `PublisherProofCallPayload::fmt` for `std::fmt::Debug`):
//! - `BRANCH-CALL-DEBUG-SECRET-FREE`: Condition: `PublisherProofRegisteredMember` or `PublisherProofCallPayload` is formatted via `std::fmt::Debug`.
//!   Decision: renders `PublisherProofRegisteredMember` with `declaration` and opaque `"<dyn IPublisherProofPort>"` and renders `PublisherProofCallPayload` with `idempotency_key` metadata and `evidence.form_descriptor()` alone without reading or emitting any byte of the underlying `SecretWrapper`. Dependency: `PublisherProofEvidenceProduct::fmt` from [`crate::declaration`], `ExecutionStageIdempotencyKey::fmt` from [`boundary_wrappers::idempotency_primitives`], and `std::fmt::Formatter::debug_struct`.
//!   Outcome: writes secret-free diagnostic text and returns `std::fmt::Result`.
//!
//! Branches (`#[cfg(any(test, feature = "test-support"))]` `PublisherProofContractCheck` and `PublisherProofContractError`):
//! - `BRANCH-CONTRACT-CHECK-ORDER-SPELLING-AND-CODE`: Condition: `PublisherProofContractCheck` variants are compared via `PartialOrd`/`Ord`, collected into `BTreeSet`, or queried via `name(self)` or `wire_code(self)`.
//!   Decision: derived `Ord` ranks all seven closed variants in strictly ascending `ALL` and nonzero `wire_code` order (`1_u8..=7_u8`), and exhaustive `match` maps each variant to its distinct lowercase snake-case `&'static str` spelling and nonzero `u8` wire code. Dependency: `Ord::cmp`.
//!   Outcome: `ALL` and `BTreeSet` iteration orders match identically and `name`/`wire_code` return the variant's exact spelling and code.
//! - `BRANCH-CONTRACT-ERROR-DISPLAY-AND-SOURCE`: Condition: any `PublisherProofContractError` variant is formatted via `std::fmt::Display` or queried via `std::error::Error::source`.
//!   Decision: exhaustive `match` renders canonical `.name()` / `.variant_name()` spellings with zero raw secret bytes and zero `Debug`-as-name output, and `Error::source` returns `Some(error)` solely on `VerdictDecodeFailed { error, .. }` and `None` on every other variant. Dependency: `PublisherProofContractCheck::name`, `PublisherProofIdentifier::name`, `PublisherProofEvidenceFormDescriptor::variant_name`, `PublisherProofVerdictFormDescriptor::variant_name`, and `PublisherProofDeclarationError::fmt` from [`crate::declaration`], plus `PublisherProofDisposition::name` from [`crate::error`].
//!   Outcome: writes secret-free diagnostic text (`std::fmt::Result`) or returns `Option<&(dyn std::error::Error + 'static)>`.
//!
//! Branches (`#[cfg(any(test, feature = "test-support"))]` `run_publisher_proof_producer_contract`):
//! - `BRANCH-PRODUCER-CONTRACT-INVALID-SAMPLE-COUNT`: Condition: `params.samples_per_form == 0`.
//!   Decision: fails closed on zero sample counts so an empty contract run never reports a vacuous pass. Dependency: none.
//!   Outcome: returns `Err(PublisherProofContractError::InvalidSampleCount { check: PublisherProofContractCheck::ProducerAcceptedFormVerdict, requested_samples: 0 })`.
//! - `BRANCH-PRODUCER-CONTRACT-MEMBER-NOT-REGISTERED`: Condition: `deps.call_deps.members.get(&params.identifier)` returns `None` or registered `declaration.identifier() != params.identifier`.
//!   Decision: fails closed when the target member under test is absent or miskeyed in `deps.call_deps.members`. Dependency: `BTreeMap::get` and `PublisherProofMemberDeclaration::identifier` from [`crate::declaration`].
//!   Outcome: returns `Err(PublisherProofContractError::MemberNotRegistered { identifier: params.identifier })`.
//! - `BRANCH-PRODUCER-CONTRACT-ACCEPTED-FORM-REJECTED`: Condition: any replayed persisted valid regression sample or seeded valid sample from `arb_publisher_proof_evidence_product_for_form` for a declared accepted evidence form returns `Err(error)` from `call_publisher_proof`.
//!   Decision: halts producer contract verification reporting the failing evidence form and `error.disposition()`. Dependency: `admit_publisher_proof_composition` from [`crate::acceptance`], `arb_publisher_proof_evidence_product_for_form` from [`crate::declaration`], `PublisherProofError::disposition` from [`crate::error`], and `call_publisher_proof`.
//!   Outcome: returns `Err(PublisherProofContractError::AcceptedFormRejected { check: PublisherProofContractCheck::ProducerAcceptedFormVerdict, evidence_form, disposition: error.disposition() })`.
//! - `BRANCH-PRODUCER-CONTRACT-VERDICT-DECODE-FAILED`: Condition: an emitted `PublisherProofVerdictProduct` fails `decode_receipt(PublisherProofVerdictReceiptParams { accepted_form: accepted.verdict_form })`.
//!   Decision: halts producer contract verification propagating the underlying `PublisherProofDeclarationError`. Dependency: `PublisherProofVerdictProduct::decode_receipt` from [`crate::declaration`].
//!   Outcome: returns `Err(PublisherProofContractError::VerdictDecodeFailed { check: PublisherProofContractCheck::ProducerAcceptedFormVerdict, expected_form: accepted.verdict_form, error })`.
//! - `BRANCH-PRODUCER-CONTRACT-VERDICT-INVARIANT-VIOLATION`: Condition: the decoded `PublisherProofVerdictView` disagrees with the input `PublisherProofEvidenceView` on inherited fields (`purpose`, `authority_posture`, `proof_class`, `claimant_principal`, `package_namespace`, `package_name`, or `upstream_attestation_presence`) or its checked validity span `expires_at_unix_seconds.checked_sub(verified_at_unix_seconds)` exceeds `accepted.effective_max_proof_validity_window_seconds` (`PC-01`, `PC-02`, `PC-03`).
//!   Decision: halts producer contract verification on any inherited-field mismatch or validity-window overflow. Dependency: `PublisherProofEvidenceProduct::decode_receipt` and `PublisherProofVerdictView` accessors from [`crate::declaration`].
//!   Outcome: returns `Err(PublisherProofContractError::VerdictInvariantViolation { check: PublisherProofContractCheck::ProducerAcceptedFormVerdict, expected_form: accepted.verdict_form })`.
//! - `BRANCH-PRODUCER-CONTRACT-NON-DETERMINISTIC-REENCODE`: Condition: re-encoding the decoded `PublisherProofVerdictView` via `PublisherProofVerdictProduct::try_new` fails or produces a value unequal to the emitted `PublisherProofVerdictProduct`.
//!   Decision: halts producer contract verification on non-canonical or non-deterministic verdict encoding. Dependency: `PublisherProofVerdictProduct::try_new` from [`crate::declaration`].
//!   Outcome: returns `Err(PublisherProofContractError::NonDeterministicVerdictReencode { check: PublisherProofContractCheck::ProducerVerdictReencodeDeterminism, verdict_form: accepted.verdict_form })`.
//! - `BRANCH-PRODUCER-CONTRACT-PASS`: Condition: every persisted valid regression sample (replayed ahead of generated samples) and every seeded valid sample across every accepted evidence form passes `call_publisher_proof`, receipt decoding, inherited-field and validity-window invariants, and deterministic re-encoding.
//!   Decision: accumulates `cases_verified` and `forms_verified` with `usize::saturating_add(1)`. Dependency: `admit_publisher_proof_composition` from [`crate::acceptance`], `arb_publisher_proof_evidence_product_for_form` from [`crate::declaration`], and `call_publisher_proof`.
//!   Outcome: returns `Ok(PublisherProofContractSuccessReturn { identifier: params.identifier, cases_verified, forms_verified })`.
//!
//! Branches (`#[cfg(any(test, feature = "test-support"))]` `run_publisher_proof_consumer_contract`):
//! - `BRANCH-CONSUMER-CONTRACT-INVALID-SAMPLE-COUNT`: Condition: `params.samples_per_form == 0` or `params.malformed_samples_per_form == 0`.
//!   Decision: fails closed on zero valid or malformed sample counts. Dependency: none.
//!   Outcome: returns `Err(PublisherProofContractError::InvalidSampleCount { check, requested_samples: 0 })` (`ConsumerAcceptedFormSuccess` or `ConsumerMalformedEncodingRefusal`).
//! - `BRANCH-CONSUMER-CONTRACT-MEMBER-NOT-REGISTERED`: Condition: `deps.call_deps.members.get(&params.identifier)` returns `None` or registered `declaration.identifier() != params.identifier`.
//!   Decision: fails closed when the target member under test is absent or miskeyed in `deps.call_deps.members`. Dependency: `BTreeMap::get` and `PublisherProofMemberDeclaration::identifier` from [`crate::declaration`].
//!   Outcome: returns `Err(PublisherProofContractError::MemberNotRegistered { identifier: params.identifier })`.
//! - `BRANCH-CONSUMER-CONTRACT-ACCEPTED-OR-BOUND-REJECTED`: Condition: any replayed persisted valid sample, seeded accepted-form sample, or declared-bound sample (`MIN_PROOF_VALIDITY_WINDOW_SECONDS` or `member.declaration.max_supported_validity_window_seconds()`) returns `Err` from `call_publisher_proof` or emits a verdict failing `decode_receipt`.
//!   Decision: halts consumer contract verification reporting `ConsumerAcceptedFormSuccess` or `ConsumerDeclaredBoundAdmitted`. Dependency: `arb_publisher_proof_evidence_product_for_form` and `PublisherProofVerdictProduct::decode_receipt` from [`crate::declaration`], `admit_publisher_proof_composition` from [`crate::acceptance`], and `call_publisher_proof`.
//!   Outcome: returns `Err(PublisherProofContractError::AcceptedFormRejected { check, evidence_form, disposition })` or `Err(PublisherProofContractError::VerdictDecodeFailed { check, expected_form, error })`.
//! - `BRANCH-CONSUMER-CONTRACT-UNACCEPTED-OR-OUT-OF-BOUND-ADMITTED`: Condition: any unaccepted variant in `ALL_EVIDENCE_FORM_DESCRIPTORS`, cross-purpose/posture mismatch (`PC-01`, `PC-02`), cross-principal mismatch, weaker maintainer-OAuth fallback under `PackageProvenanceAvailability::Available` (`PC-01`, `PC-03`), below-minimum-strength plan (`PC-03`), or just-outside-declared-bound validity window returns `Ok` instead of `Err(ValueRefusal)` from `call_publisher_proof` or direct `member.port.verify_proof`.
//!   Decision: halts consumer contract verification on any fail-open admission (`ConsumerUnacceptedFormRefusal` or `ConsumerOutOfBoundRefused`). Dependency: `ALL_EVIDENCE_FORM_DESCRIPTORS`, `arb_publisher_proof_evidence_product_for_form`, and `PublisherProofPlanParams::try_new` from [`crate::declaration`], `admit_publisher_proof_composition` from [`crate::acceptance`], `call_publisher_proof`, and `IPublisherProofPort::verify_proof` from [`crate::port`].
//!   Outcome: returns `Err(PublisherProofContractError::UnacceptedFormAdmitted { check, evidence_form })`.
//! - `BRANCH-CONSUMER-CONTRACT-MALFORMED-ADMITTED`: Condition: any persisted malformed regression sample (replayed ahead of generated samples) or shrinking malformed evidence sample from `arb_malformed_publisher_proof_evidence_product` under an accepted form descriptor returns `Ok` from `call_publisher_proof`.
//!   Decision: halts consumer contract verification on fail-open receipt decoding (`ConsumerMalformedEncodingRefusal`). Dependency: `arb_malformed_publisher_proof_evidence_product` from [`crate::declaration`] and `call_publisher_proof`.
//!   Outcome: returns `Err(PublisherProofContractError::MalformedEvidenceAdmitted { check: PublisherProofContractCheck::ConsumerMalformedEncodingRefusal, evidence_form })`.
//! - `BRANCH-CONSUMER-CONTRACT-UNEXPECTED-DISPOSITION`: Condition: any unaccepted-form, strength, posture, out-of-bound, or malformed-encoding check returns `Err(error)` whose `error.disposition() != PublisherProofDisposition::ValueRefusal`.
//!   Decision: enforces that every form, policy, bound, and malformed-encoding refusal reports `PublisherProofDisposition::ValueRefusal` rather than `PreEffectFailure`, `SettledPostEffectFailure`, or `AmbiguousInFlightFailure`. Dependency: `PublisherProofError::disposition` from [`crate::error`].
//!   Outcome: returns `Err(PublisherProofContractError::UnexpectedRefusalDisposition { check, evidence_form, expected_disposition: PublisherProofDisposition::ValueRefusal, actual_disposition: error.disposition() })`.
//! - `BRANCH-CONSUMER-CONTRACT-PASS`: Condition: every accepted-form sample, declared-bound check, out-of-bound refusal, unaccepted-form/strength/posture/principal refusal (via both `call_publisher_proof` and direct `IPublisherProofPort::verify_proof`), and persisted plus generated malformed-encoding refusal passes with `PublisherProofDisposition::ValueRefusal` on every refusal.
//!   Decision: accumulates `cases_verified` and `forms_verified` with `usize::saturating_add(1)`. Dependency: `ALL_EVIDENCE_FORM_DESCRIPTORS`, `arb_publisher_proof_evidence_product_for_form`, and `arb_malformed_publisher_proof_evidence_product` from [`crate::declaration`], `admit_publisher_proof_composition` from [`crate::acceptance`], `call_publisher_proof`, and `IPublisherProofPort::verify_proof` from [`crate::port`].
//!   Outcome: returns `Ok(PublisherProofContractSuccessReturn { identifier: params.identifier, cases_verified, forms_verified })`.

#[cfg(any(test, feature = "test-support"))]
mod contract_consumer;
#[cfg(any(test, feature = "test-support"))]
mod contract_consumer_checks;
#[cfg(any(test, feature = "test-support"))]
mod contract_producer;
#[cfg(any(test, feature = "test-support"))]
mod contract_types;
mod dispatch;
mod interface;
#[cfg(any(test, feature = "test-support"))]
mod interface_contract;
#[cfg(any(test, feature = "test-support"))]
mod mock;
mod telemetry;
#[cfg(test)]
mod test_call;
#[cfg(test)]
mod test_call_dispatch;
#[cfg(test)]
mod test_consumer_contract;
#[cfg(test)]
mod test_contract_types;
#[cfg(test)]
mod test_harness;
#[cfg(test)]
mod test_producer_contract;
#[cfg(test)]
mod test_telemetry;

#[cfg(any(test, feature = "test-support"))]
pub use self::contract_consumer::run_publisher_proof_consumer_contract;
#[cfg(any(test, feature = "test-support"))]
pub use self::contract_producer::run_publisher_proof_producer_contract;
pub use self::dispatch::call_publisher_proof;
pub use self::interface::{
    CallPublisherProofFn, PublisherProofCallDeps, PublisherProofCallFuture,
    PublisherProofCallParams, PublisherProofCallPayload, PublisherProofCallReturn,
    PublisherProofMemberRegistry, PublisherProofPortHandle, PublisherProofRegisteredMember,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::interface_contract::{
    PublisherProofConsumerContractParams, PublisherProofContractCheck, PublisherProofContractDeps,
    PublisherProofContractError, PublisherProofContractFuture, PublisherProofContractPayload,
    PublisherProofContractReturn, PublisherProofContractSuccessReturn,
    PublisherProofProducerContractParams, RunPublisherProofConsumerContractFn,
    RunPublisherProofProducerContractFn,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock::{
    PublisherProofCallDepsOverrides, PublisherProofCallParamsOverrides,
    PublisherProofCallPayloadOverrides, PublisherProofConsumerContractParamsOverrides,
    PublisherProofContractDepsOverrides, PublisherProofContractPayloadOverrides,
    PublisherProofContractSuccessReturnOverrides, PublisherProofProducerContractParamsOverrides,
    PublisherProofRegisteredMemberOverrides, build_publisher_proof_call_deps,
    build_publisher_proof_call_params, build_publisher_proof_call_payload,
    build_publisher_proof_consumer_contract_params, build_publisher_proof_contract_deps,
    build_publisher_proof_contract_payload, build_publisher_proof_contract_success_return,
    build_publisher_proof_producer_contract_params, build_publisher_proof_registered_member,
    mock_call_publisher_proof, mock_run_publisher_proof_consumer_contract,
    mock_run_publisher_proof_producer_contract,
};
