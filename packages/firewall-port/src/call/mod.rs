//! Single host firewall family call entrypoint supporting fresh and resume-by-key envelopes alongside `test-support` producer and consumer contract runners over [`crate::declaration`], [`crate::error`], [`crate::port`], [`crate::acceptance`], [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`boundary_wrappers::idempotency_primitives`], [`protocol_products::deployment_identity`], and [`protocol_products::swarm_locators`].
//!
//! This family-call folder sits directly above [`crate::declaration`], [`crate::error`], [`crate::port`], and [`crate::acceptance`] (building over [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`boundary_wrappers::idempotency_primitives`], [`protocol_products::deployment_identity`], and [`protocol_products::swarm_locators`]) with zero concrete, adapter, or live operating-system process-boundary dependencies and zero reverse dependency on sibling reconciliation or `test-support` port-substitute folders.
//! It owns the sole `firewall-port` family dispatch entrypoint `invoke_firewall` over `FirewallCallDeps` (keyed deterministically by `FirewallIdentifier` in a non-empty `BTreeMap` pairing each constructed `IFirewallPort` handle with its validated `FirewallMemberDeclaration`), enforcing pre-dispatch member selection, `StandardExecution` payload admission, and `ReceiptCheck` member composition acceptance while preserving unconsumed move-only `FirewallPresenceNonce` inputs across every pre-effect refusal and instrumenting every call through `tracing`, alongside reusable `test-support` producer-contract and consumer-contract verification runners consumed by `firewall-port` port-substitute verification and operating-system firewall adapter test targets.
//!
//! Requirements:
//! - `SI-19`
//! - `ST-06`
//!
//! Architectural surface and owned types:
//! - Family-call signature, port-handle, member-map, and direct two-arm outcome aliases (returning `FirewallOutput` or pointer-sized `FirewallError` directly inside the family-named sendable future with zero per-function return wrapper and zero inline composed generics):
//!   - `FirewallPortHandle` (`Arc<dyn IFirewallPort>` over `IFirewallPort` from [`crate::port`], enabling post-fold composition roots to construct each operating-system firewall adapter once and share its dynamically dispatchable handle across stage execution and background reconciliation without leaking concrete or vendor types).
//!   - `FirewallRegisteredMemberMap` (`BTreeMap<FirewallIdentifier, FirewallRegisteredMember>` over `FirewallIdentifier` from [`crate::declaration`], ordered deterministically by derived `FirewallIdentifier` `Ord` with zero hash-map iteration variance).
//!   - `FirewallCallDepsReturn` (`Result<FirewallCallDeps, FirewallCallConstructionError>`).
//!   - `FirewallCallReturn` (`Result<FirewallOutput, FirewallError>` over `FirewallOutput` from [`crate::port`] and `FirewallError` from [`crate::error`]).
//!   - `FirewallCallFuture<'a>` (`Pin<Box<dyn Future<Output = FirewallCallReturn> + Send + 'a>>`).
//!   - `InvokeFirewallFn` (`for<'a> fn(&'a FirewallCallDeps, FirewallCallParams, FirewallCallPayload) -> FirewallCallFuture<'a>`).
//!   - `invoke_firewall<'a>(deps: &'a FirewallCallDeps, params: FirewallCallParams, payload: FirewallCallPayload) -> FirewallCallFuture<'a>`.
//! - Registered member entry, validated `BTreeMap` call dependencies, call parameters, move-only call payload, and construction error:
//!   - `FirewallRegisteredMemberParams { pub declaration: FirewallMemberDeclaration, pub port: FirewallPortHandle }` and `FirewallRegisteredMember` (`Clone`, `Send + Sync + 'static`, holding private `declaration: FirewallMemberDeclaration` from [`crate::declaration`] and private `port: FirewallPortHandle`):
//!     - Constructed infallibly via `FirewallRegisteredMember::new(params: FirewallRegisteredMemberParams) -> Self` because `FirewallMemberDeclaration` already seals all slot-form, cross-slot, port-envelope, finality, crash-repetition, and refusal-posture invariants at construction.
//!     - Exposes `const fn declaration(&self) -> &FirewallMemberDeclaration`, `fn identifier(&self) -> FirewallIdentifier` (projecting `self.declaration.identifier()`), `const fn port(&self) -> &FirewallPortHandle`, and `fn port_ref(&self) -> &dyn IFirewallPort`, plus secret-free `std::fmt::Debug` rendering `identifier.name()` and `declaration` without requiring `IFirewallPort: Debug`.
//!     - Pairing `FirewallMemberDeclaration` with `FirewallPortHandle` inside `FirewallRegisteredMember` lets composition roots bind member declarations collected before the fold alongside post-fold port handles once, so `invoke_firewall` enforces `admit_firewall_composition` (`ReceiptCheck`) against the selected member's declaration without forcing concrete callers such as `concrete-install-stage` to import concrete or adapter packages or carry member declarations in `FirewallCallParams`.
//!   - `FirewallCallDepsConstructorParams { pub members: FirewallRegisteredMemberMap }` and `FirewallCallDeps` (`Clone`, `Send + Sync + 'static`, holding private non-empty `members: FirewallRegisteredMemberMap`):
//!     - Constructed via `FirewallCallDeps::try_new(params: FirewallCallDepsConstructorParams) -> FirewallCallDepsReturn`, refusing empty maps (`EmptyRegisteredMembers`) and refusing any entry whose `BTreeMap` key disagrees with `member.identifier()` (`MemberKeyIdentifierMismatch { map_key, declared_identifier }`) in ascending `FirewallIdentifier` key order so cross-platform dispatch miswiring is unrepresentable.
//!     - Exposes `const fn members(&self) -> &FirewallRegisteredMemberMap`, `fn member(&self, identifier: FirewallIdentifier) -> Option<&FirewallRegisteredMember>`, `fn contains_identifier(&self, identifier: FirewallIdentifier) -> bool`, `fn registered_identifiers(&self) -> BTreeSet<FirewallIdentifier>`, and `fn member_count(&self) -> usize` (named `member_count` rather than `len` because non-empty construction makes emptiness impossible and avoids tautological `is_empty` predicates), plus secret-free `std::fmt::Debug`.
//!   - `FirewallCallParams` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; `pub identifier: FirewallIdentifier`, `pub plan_params: FirewallStagePlanParams` over [`crate::declaration`]).
//!   - Move-only (`!Clone`, `!Copy`, `Send + Sync + 'static`, zero `Arc`/`Rc` handles, zero raw secret or nonce bytes) `FirewallCallPayload { pub idempotency_key: StageIdempotencyKey, pub envelope: FirewallInvocationEnvelope }` (over `StageIdempotencyKey` from [`boundary_wrappers::idempotency_primitives`] and `FirewallInvocationEnvelope` from [`crate::port`]):
//!     - Exposes `const fn envelope_kind(&self) -> FirewallInvocationEnvelopeKind`, `const fn fresh_input(&self) -> Option<&FirewallInput>`, `fn input_forms(&self) -> Option<FirewallInputForms>`, consuming `fn into_port_payload(self) -> FirewallPortPayload`, and consuming `fn into_unconsumed_presence_nonce(self) -> Option<FirewallPresenceNonce>` (over `FirewallPresenceNonce` from [`crate::declaration`]).
//!     - Implements descriptor-only `std::fmt::Debug` and `std::fmt::Display` (formatting `idempotency_key` scope and issue metadata alongside `envelope`'s descriptor-only summary without reading raw single-use nonce bytes) and `#[cfg(any(test, feature = "test-support"))]` `PartialEq` and `Eq` (comparing `FirewallInvocationEnvelope` in constant time over wrapped `FirewallPresenceNonce` bytes).
//!   - Direct `tracing` instrumentation on `invoke_firewall`:
//!     - Attaches `tracing::info_span!("firewall_port.call", ...)` to the returned future via `tracing::Instrument::instrument` (never holding a synchronous entered span guard across `.await`), recording `member_identifier` (`params.identifier.name()`), `stage_operation` (`params.plan_params.operation_kind().name()`), `idempotency_scope` (`payload.idempotency_key.scope_kind().name()`), `issued_at_unix_millis` (`payload.idempotency_key.issued_at_unix_millis()`), `envelope_kind` (`payload.envelope_kind().name()`), and public non-secret correlation and stage-identity key digests.
//!     - Emits a structured outcome event inside that span on every completion path carrying monotonic elapsed telemetry duration (`std::time::Instant::elapsed`, read solely for diagnostic event reporting and never entering domain logic, branching, or returned values) alongside secret-free canonical identifiers and form descriptors (`output_form`, `applied_status.name()`, `port_mapping_status.name()`, `consent_trace_disposition.name()`, and `settled_fencing_token` on `Ok`; `disposition.name()`, `cause_kind.name()`, optional `refusal_kind.name()` and `FirewallRefusalDetail`, `recovery_action.name()`, and descriptor-only `unconsumed_presence_slot_form` on `Err`).
//!   - Uniquely owned thread-safe construction error `FirewallCallConstructionError` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`, holding zero `Arc`/`Rc` handles and zero raw secret or nonce bytes, with zero shared prefix or suffix across variants):
//!     - Enumerates `EmptyRegisteredMembers` and `MemberKeyIdentifierMismatch { map_key: FirewallIdentifier, declared_identifier: FirewallIdentifier }`.
//! - Behind `#[cfg(any(test, feature = "test-support"))]`:
//!   - Contract-runner bounds and deterministic verification constants:
//!     - `MIN_FIREWALL_CONTRACT_SAMPLES_PER_FORM` (`1_usize`) and `MAX_FIREWALL_CONTRACT_SAMPLES_PER_FORM` (`64_usize`, bounding per-form seeded `proptest` sample batches so adapter and port-substitute contract suites complete deterministically within verification budgets while covering declared bounds and interior ranges).
//!     - `FIREWALL_CONTRACT_DEFAULT_SEED` (`[0x46_u8; 32]`, deterministic `32`-byte `proptest` RNG seed) and `FIREWALL_CONTRACT_DIGEST_KEY` (`[0x5A_u8; 32]`, non-empty `32`-byte `KMAC256` verification key within `MAX_DIGEST_KEY_BYTE_LENGTH` from [`boundary_wrappers::secret_wrapper`] for `FirewallOutput::keyed_digest` determinism verification).
//!   - Closed contract-domain, producer-check, consumer-check, and boundary-probe identifiers (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`), each unit closed set declaring `ALL` in strictly ascending `Ord` declaration order, total canonical lowercase snake-case `const fn name(self) -> &'static str`, and boundary text admission `try_from_name(name: &str) -> <Identifier>AdmissionReturn` (`Result<<Identifier>, FirewallContractIdentifierError>`, delegated by `TryFrom<&str>`):
//!     - `FirewallContractDomain` (`FirewallContractDomainAdmissionReturn`; `Domain`, `ProducerCheck`, `ConsumerCheck`, `BoundaryProbeKind`; spellings `"domain"`, `"producer_check"`, `"consumer_check"`, `"boundary_probe_kind"`).
//!     - `FirewallProducerContractCheck` (`FirewallProducerContractCheckAdmissionReturn`; `AcceptedFreshConformity`, `OutputPrincipalReceiptDecode`, `OutputKeyedDigestDeterminism`, `SettledResumeByKeyReplay`; spellings `"accepted_fresh_conformity"`, `"output_principal_receipt_decode"`, `"output_keyed_digest_determinism"`, `"settled_resume_by_key_replay"`).
//!     - `FirewallConsumerContractCheck` (`FirewallConsumerContractCheckAdmissionReturn`; `AcceptedCombinationSucceeds`, `UnselectedIdentifierRefused`, `UnacceptedRuleFormRefused`, `UnacceptedPresenceFormRefused`, `CrossSlotViolationRefused`, `AtDeclaredBoundSucceeds`, `OutsideDeclaredBoundRefused`, `MalformedPrincipalValueRefused`, `InvalidKeyOrEnvelopeRefused`; canonical snake-case spellings matching each variant).
//!     - `FirewallBoundaryProbeKind` (`FirewallBoundaryProbeKindAdmissionReturn`; `AdmittedEnvelopeStartPort`, `AdmittedEnvelopeEndPort`, `BelowAdmittedEnvelopeStartPort`, `AboveAdmittedEnvelopeEndPort`, `MinUnprivilegedPortAtBound`, `BelowMinUnprivilegedPort`, `ExplicitRangeMinTwoPorts`, `ExplicitRangeMemberMaxPorts`, `AboveExplicitRangeMemberMaxPorts`, `RuleLabelMinLength`, `RuleLabelMaxLength`; canonical snake-case spellings matching each variant).
//!     - Uniquely owned identifier admission error `FirewallContractIdentifierError` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`; `UnknownIdentifierName { domain: FirewallContractDomain, unrecognized_name: String }`).
//!   - Reconstructable regression-replay fixtures (`Clone`, `Debug`, `PartialEq`, `Eq`, storing canonical components so `!Clone` `FirewallPresenceNonce` wrappers over [`boundary_wrappers::single_use_wrapper`] are freshly rebuilt on every replay pass before seeded cases run):
//!     - `FirewallPresenceNonceSample { pub active_form: FirewallActivePresenceForm, pub nonce_bytes: Vec<u8> }` exposing `rebuild_nonce(&self) -> FirewallPresenceNonceReturn` (delegating to `FirewallPresenceNonce::try_new` from [`crate::declaration`]).
//!     - `FirewallProducerRegressionCase { pub plan_params: FirewallStagePlanParams, pub rule_spec: FirewallRuleSpec, pub presence_sample: Option<FirewallPresenceNonceSample>, pub idempotency_key: StageIdempotencyKey }` (over [`crate::declaration`] and `StageIdempotencyKey` from [`boundary_wrappers::idempotency_primitives`]).
//!     - Closed replay subject `FirewallConsumerRegressionSubject` (`AcceptedFresh { plan_params: FirewallStagePlanParams, rule_spec: FirewallRuleSpec, presence_sample: Option<FirewallPresenceNonceSample>, idempotency_key: StageIdempotencyKey }`, `MalformedPrincipalFresh { plan_params: FirewallStagePlanParams, rule_spec: FirewallRuleSpec, presence_sample: Option<FirewallPresenceNonceSample>, idempotency_key: StageIdempotencyKey }`, `ExpectedRefusalFresh { target_identifier: FirewallIdentifier, plan_params: FirewallStagePlanParams, rule_spec: FirewallRuleSpec, presence_sample: Option<FirewallPresenceNonceSample>, idempotency_key: StageIdempotencyKey, expected_disposition: FirewallDisposition }`) and `FirewallConsumerRegressionCase { pub check: FirewallConsumerContractCheck, pub subject: FirewallConsumerRegressionSubject }`.
//!   - Reusable four-slot `Send`-future producer-contract test runner `run_firewall_producer_contract` (`RunFirewallProducerContractFn`, `FirewallProducerContractFuture<'a>`, `FirewallProducerContractReturn = Result<FirewallProducerContractSuccessReturn, FirewallProducerContractError>`):
//!     - Takes `deps: &'a FirewallProducerContractDeps` (`pub call_deps: FirewallCallDeps`), `params: FirewallProducerContractParams` (`pub identifier: FirewallIdentifier`, `pub samples_per_form: usize`, `pub rng_seed: [u8; 32]`, `pub verify_settled_resume_by_key: bool`), and `payload: FirewallProducerContractPayload` (`pub regression_cases: Vec<FirewallProducerRegressionCase>`, where `Vec` preserves deterministic replay-first ordering).
//!     - Draws seeded `PrincipalId` samples via `arb_principal_id_for_form` from [`protocol_products::deployment_identity`], boundary and interior `FirewallPortRange` and `FirewallRuleLabel` values, host-wide and non-bogon `SpecificIpv4`/`SpecificIpv6` `FirewallInterfaceTarget` values over [`protocol_products::swarm_locators`], and `32`/`64`-byte `FirewallPresenceNonce` samples inside synchronous blocks that drop `!Send` `proptest` `TestRunner` and `ValueTree` handles prior to every `.await` point so `FirewallProducerContractFuture` remains `Send`.
//!     - Seeds provisional rule state via `invoke_firewall` (`ApplyConsentedRule`, `Compensable`) ahead of `FinalizeProvisionalRule` and `CompensateRule` cases whenever the member declaration admits the companion provisional apply form.
//!     - Verifies `AcceptedFreshConformity` (`output.output_form() == accepted_forms.rule_outcome_form` from `admit_firewall_composition` in [`crate::acceptance`] plus `FirewallOutput::verify_against_input_spec` in [`crate::port`]), `OutputPrincipalReceiptDecode` (`PrincipalId::decode_receipt`), `OutputKeyedDigestDeterminism` (`FirewallOutput::keyed_digest` over `SecretWrapper` from [`boundary_wrappers::secret_wrapper`]), and optional `SettledResumeByKeyReplay` (`FirewallInvocationEnvelope::ResumeByKey` under the settled `StageIdempotencyKey`).
//!     - Returns `FirewallProducerContractSuccessReturn` (`identifier`, `replayed_regression_cases`, `verified_accepted_combinations`, `verified_fresh_invocations`, `verified_resume_replays`) or `< 128`-byte `FirewallProducerContractError` (`SampleCountOutOfBounds { actual, min, max }`, `UnregisteredTargetIdentifier { identifier }`, `SampleGenerationFailed { detail }`, `CheckFailed(Box<FirewallProducerContractFailureDetail>)` carrying `check`, minimized `regression_case`, and secret-free `diagnostic`).
//!   - Reusable four-slot `Send`-future consumer-contract test runner `run_firewall_consumer_contract` (`RunFirewallConsumerContractFn`, `FirewallConsumerContractFuture<'a>`, `FirewallConsumerContractReturn = Result<FirewallConsumerContractSuccessReturn, FirewallConsumerContractError>`):
//!     - Takes `deps: &'a FirewallConsumerContractDeps` (`pub call_deps: FirewallCallDeps`), `params: FirewallConsumerContractParams` (`pub identifier: FirewallIdentifier`, `pub samples_per_form: usize`, `pub rng_seed: [u8; 32]`), and `payload: FirewallConsumerContractPayload` (`pub regression_cases: Vec<FirewallConsumerRegressionCase>`, replayed ahead of seeded cases).
//!     - Exercises `invoke_firewall` across all accepted `(rule_form, presence_form, effect_mode)` combinations (`AcceptedCombinationSucceeds`), unselected `FirewallIdentifier` values absent from `deps.call_deps` (`UnselectedIdentifierRefused`), every closed `FirewallRuleFormDescriptor`, `FirewallPresenceSlotFormDescriptor`, and `FirewallFinalityMode` variant rejected by `declaration` (`UnacceptedRuleFormRefused`, `UnacceptedPresenceFormRefused`), and cross-slot `MutationRequiresSingleUsePresenceAndQueryForbidsPresence` violations (`CrossSlotViolationRefused`).
//!     - Exercises acceptance at and refusal immediately outside every declared `admitted_port_envelope`, `MIN_UNPRIVILEGED_FIREWALL_PORT`, `max_explicit_range_ports`, and `FirewallRuleLabel` bound (`AtDeclaredBoundSucceeds`, `OutsideDeclaredBoundRefused`), `arb_malformed_principal_id` corrupt `PrincipalId` encodings from [`protocol_products::deployment_identity`] under accepted form descriptors (`MalformedPrincipalValueRefused`, proving the member's receipt decoder rejects malformed wire bytes with `ValueRefusal`), and invalid `SagaRun`, execution-scope, and read-only `ResumeByKey` payloads (`InvalidKeyOrEnvelopeRefused`).
//!     - Verifies on every refusal carrying a `FirewallPresenceNonce` that `FirewallError::into_unconsumed_presence_nonce` recovers the exact wrapper intact, returning `FirewallConsumerContractSuccessReturn` or `< 128`-byte `FirewallConsumerContractError` (`SampleCountOutOfBounds`, `UnregisteredTargetIdentifier`, `SampleGenerationFailed`, `CheckFailed(Box<FirewallConsumerContractFailureDetail>)` carrying `check`, `boundary_probe: Option<FirewallBoundaryProbeKind>`, minimized `regression_case`, and secret-free `diagnostic`).
//!   - Owned-object builders and standalone function mocks:
//!     - Handed-port builders (omitting injected port handles from `*Overrides` per builder handed-field rules, while `firewall-port/call` unit tests exercise `invoke_firewall` and both contract runners over local `IFirewallPort` test harnesses because `firewall-port/port_substitute` sits downstream of `firewall-port/call`): `FirewallRegisteredMemberParamsOverrides` (`pub declaration: Option<FirewallMemberDeclaration>`), `build_firewall_registered_member_params(port: FirewallPortHandle, overrides: FirewallRegisteredMemberParamsOverrides)`, and `build_firewall_registered_member(port: FirewallPortHandle, overrides: FirewallRegisteredMemberParamsOverrides)`.
//!     - Handed-deps builders: fieldless `FirewallCallDepsConstructorParamsOverrides`, `build_firewall_call_deps_constructor_params(members: FirewallRegisteredMemberMap, overrides: FirewallCallDepsConstructorParamsOverrides)`, `build_firewall_call_deps(members: FirewallRegisteredMemberMap, overrides: FirewallCallDepsConstructorParamsOverrides)`, fieldless `FirewallProducerContractDepsOverrides` with `build_firewall_producer_contract_deps(call_deps: FirewallCallDeps, overrides: FirewallProducerContractDepsOverrides)`, and fieldless `FirewallConsumerContractDepsOverrides` with `build_firewall_consumer_contract_deps(call_deps: FirewallCallDeps, overrides: FirewallConsumerContractDepsOverrides)`.
//!     - Standard `<Type>Overrides` and `build_<type>` builders for `FirewallCallParams`, `FirewallCallPayload`, `FirewallPresenceNonceSample`, `FirewallProducerRegressionCase`, `FirewallConsumerRegressionCase`, `FirewallProducerContractParams`, `FirewallProducerContractPayload`, `FirewallProducerContractSuccessReturn`, `FirewallProducerContractFailureDetail`, `FirewallConsumerContractParams`, `FirewallConsumerContractPayload`, `FirewallConsumerContractSuccessReturn`, and `FirewallConsumerContractFailureDetail`, alongside `mock_invoke_firewall`, `mock_run_firewall_producer_contract`, and `mock_run_firewall_consumer_contract` (with zero enum builders on closed-set identifiers, `FirewallConsumerRegressionSubject`, or error enums).
//!
//! Branches (`FirewallRegisteredMember::new`, accessors, and `FirewallRegisteredMember::fmt`):
//! - `BRANCH-REGISTERED-MEMBER-NEW-AND-INSPECT`: Condition: `FirewallRegisteredMember::new` receives `FirewallRegisteredMemberParams { declaration, port }` and is queried via `declaration`, `identifier`, `port`, `port_ref`, or `std::fmt::Debug`.
//!   Decision: seals validated `declaration` and `port` in private fields, borrows `&self.declaration`, projects `self.declaration.identifier()`, borrows `&self.port` and `&*self.port`, and formats `self.identifier().name()` alongside `self.declaration` in `Debug` without requiring `IFirewallPort: Debug`. Dependency: `FirewallMemberDeclaration::identifier` and `FirewallIdentifier::name` from [`crate::declaration`], plus `std::fmt::Formatter::debug_struct`.
//!   Outcome: returns `FirewallRegisteredMember`, exact declaration and port borrows, `FirewallIdentifier`, and secret-free `std::fmt::Result`.
//!
//! Branches (`FirewallCallDeps::try_new`, lookup and projection accessors, and `FirewallCallDeps::fmt`):
//! - `BRANCH-CALL-DEPS-EMPTY-REFUSED`: Condition: `FirewallCallDeps::try_new` receives `params.members.is_empty()`.
//!   Decision: refuses constructing a family-call dependency registry holding zero operating-system firewall adapter members. Dependency: `BTreeMap::is_empty`.
//!   Outcome: returns `Err(FirewallCallConstructionError::EmptyRegisteredMembers)`.
//! - `BRANCH-CALL-DEPS-KEY-IDENTIFIER-MISMATCH-REFUSED`: Condition: `params.members` is non-empty and at least one `(map_key, member)` entry in deterministic ascending `BTreeMap` key order satisfies `*map_key != member.identifier()`.
//!   Decision: refuses cross-platform miswiring between a `BTreeMap` dispatch key and the member's declared `FirewallIdentifier` at the earliest offending key. Dependency: `FirewallRegisteredMember::identifier`.
//!   Outcome: returns `Err(FirewallCallConstructionError::MemberKeyIdentifierMismatch { map_key, declared_identifier: member.identifier() })`.
//! - `BRANCH-CALL-DEPS-TRY-NEW-VALID-AND-LOOKUP`: Condition: `params.members` is non-empty and every `(map_key, member)` entry satisfies `*map_key == member.identifier()`, and the constructed `FirewallCallDeps` is queried via `members`, `member`, `contains_identifier`, `registered_identifiers`, `member_count`, or `std::fmt::Debug`.
//!   Decision: seals `params.members` into `FirewallCallDeps`, resolves `member` and `contains_identifier` via `BTreeMap::get` and `BTreeMap::contains_key`, collects `registered_identifiers` into an ordered `BTreeSet<FirewallIdentifier>`, reports `self.members.len()` in `member_count`, and formats `member_count` and registered member summaries in `Debug`. Dependency: `BTreeMap::get`, `BTreeMap::contains_key`, `BTreeMap::keys`, `BTreeMap::len`, and `std::fmt::Formatter::debug_struct`.
//!   Outcome: returns `Ok(FirewallCallDeps)`, `Some(&FirewallRegisteredMember)` for registered identifiers and `None` for unregistered identifiers, ordered `BTreeSet<FirewallIdentifier>`, nonzero `usize` member count, and secret-free `std::fmt::Result`.
//!
//! Branches (`FirewallCallParams` canonical `Ord` ordering and `FirewallCallPayload` projections, conversion, single-use recovery, descriptor-only formatting, and test-configuration equality):
//! - `BRANCH-CALL-PARAMS-ORDER`: Condition: sample `FirewallCallParams` values varying across `FirewallIdentifier` (`Windows`, `Macos`, `Linux`) and `FirewallStagePlanParams` fields are compared under `Ord` and inserted into `BTreeSet`.
//!   Decision: derived `Ord` ranks `FirewallCallParams` deterministically by `FirewallIdentifier` declaration order then `FirewallStagePlanParams` field order. Dependency: `Ord::cmp`.
//!   Outcome: `BTreeSet` iteration order matches strictly ascending `(identifier, plan_params)` order.
//! - `BRANCH-CALL-PAYLOAD-FRESH-PROJECTIONS-AND-RECOVERY`: Condition: `FirewallCallPayload { idempotency_key, envelope: FirewallInvocationEnvelope::Fresh(input) }` is queried via `envelope_kind`, `fresh_input`, or `input_forms`, or consumed via `into_port_payload` or `into_unconsumed_presence_nonce`.
//!   Decision: delegates non-consuming projections to `FirewallInvocationEnvelope::kind`, `fresh_input`, and `input_forms`, moves `(idempotency_key, envelope)` into `FirewallPortPayload`, or extracts `envelope.into_unconsumed_presence_nonce()` once by move without cloning. Dependency: `FirewallInvocationEnvelope::kind`, `FirewallInvocationEnvelope::fresh_input`, `FirewallInvocationEnvelope::input_forms`, and `FirewallInvocationEnvelope::into_unconsumed_presence_nonce` from [`crate::port`].
//!   Outcome: returns `FirewallInvocationEnvelopeKind::Fresh`, `Some(&FirewallInput)`, `Some(FirewallInputForms)`, `FirewallPortPayload`, or `Option<FirewallPresenceNonce>` by move.
//! - `BRANCH-CALL-PAYLOAD-RESUME-BY-KEY-PROJECTIONS-AND-RECOVERY`: Condition: `FirewallCallPayload { idempotency_key, envelope: FirewallInvocationEnvelope::ResumeByKey }` is queried via `envelope_kind`, `fresh_input`, or `input_forms`, or consumed via `into_port_payload` or `into_unconsumed_presence_nonce`.
//!   Decision: reports `FirewallInvocationEnvelopeKind::ResumeByKey` and `None` across fresh-input projections and single-use recovery, and packages `FirewallPortPayload` carrying `ResumeByKey` in `into_port_payload`. Dependency: `FirewallInvocationEnvelope::kind` and `FirewallInvocationEnvelope::into_unconsumed_presence_nonce` from [`crate::port`].
//!   Outcome: returns `FirewallInvocationEnvelopeKind::ResumeByKey`, `None`, `FirewallPortPayload`, and `None` on single-use extraction.
//! - `BRANCH-CALL-PAYLOAD-DESCRIPTOR-ONLY-FORMAT-AND-TEST-EQ`: Condition: `FirewallCallPayload` is formatted via `std::fmt::Debug` or `std::fmt::Display`, or compared via `PartialEq::eq` under `#[cfg(any(test, feature = "test-support"))]`.
//!   Decision: formats `idempotency_key.scope_kind().name()`, `idempotency_key.issued_at_unix_millis()`, and `FirewallInvocationEnvelope`'s descriptor-only `Debug` and `Display` without reading raw nonce bytes, and under test configuration compares `idempotency_key` alongside constant-time `FirewallInvocationEnvelope::eq`. Dependency: `StageIdempotencyKey::scope_kind`, `StageIdempotencyKey::issued_at_unix_millis`, and `IdempotencyScopeKind::name` from [`boundary_wrappers::idempotency_primitives`], plus `FirewallInvocationEnvelope::fmt` and `FirewallInvocationEnvelope::eq` from [`crate::port`].
//!   Outcome: writes secret-free descriptor-only diagnostic output and evaluates deterministic test-configuration equality.
//!
//! Branches (`invoke_firewall`):
//! - `BRANCH-CALL-UNSELECTED-IDENTIFIER`: Condition: `deps.member(params.identifier)` returns `None`.
//!   Decision: refuses dispatching to an unregistered `FirewallIdentifier`, moves `payload.into_unconsumed_presence_nonce()` into `FirewallError::from_pre_effect_refusal` (`FirewallPreEffectDisposition::PreEffectFailure`, `FirewallPreEffectRefusalDetail::UnselectedIdentifier { identifier: params.identifier }`), and emits a structured error event inside the `firewall_port.call` `tracing` span. Dependency: `FirewallCallDeps::member`, `FirewallCallPayload::into_unconsumed_presence_nonce`, `FirewallError::from_pre_effect_refusal` from [`crate::error`], and `tracing::Instrument::instrument`.
//!   Outcome: returns `Err(FirewallError)` (`PreEffectFailure`, `UnselectedIdentifier { identifier: params.identifier }`, carrying any unconsumed `FirewallPresenceNonce`).
//! - `BRANCH-CALL-PAYLOAD-ADMISSION-REFUSED`: Condition: `deps.member(params.identifier)` returns `Some(registered)` and `payload.into_port_payload().admit_for_params(FirewallPortParams::from_standard_execution(FirewallStandardPortParams { plan_params: params.plan_params }))` returns `Err(admission_error)` (on `SagaRun` correlation key, disallowed `ExecutionIdempotencyScopeKind`, `ResumeByKey` on `ReadOnlyInspection`, `Fresh` cross-slot presence violation, or `FirewallRuleSpec` form or port-range mismatch against `params.plan_params`).
//!   Decision: short-circuits ahead of port dispatch, emits a structured error event inside the `firewall_port.call` `tracing` span with descriptor-only diagnostics, and surfaces `admission_error` unchanged. Dependency: `FirewallPortParams::from_standard_execution` and `FirewallPortPayload::admit_for_params` from [`crate::port`], plus `tracing::Instrument::instrument`.
//!   Outcome: returns `Err(FirewallError)` (`ValueRefusal`, `ReceiptFormRefusal`, carrying any unconsumed `FirewallPresenceNonce`).
//! - `BRANCH-CALL-FRESH-ACCEPTANCE-REFUSED`: Condition: `deps.member(params.identifier)` returns `Some(registered)`, `admit_for_params` returns `Ok(admitted)` holding `FirewallInvocationEnvelope::Fresh(ref input)`, and `ReceiptCheck` `admit_firewall_composition` over `(registered.declaration().clone(), params.plan_params, required_reachability)` and `(input.input_forms(), Some(input.rule_spec().authorizing_principal().form_descriptor()), input.presence_single_use_form_descriptor(), Some(admitted.execution_key.execution_scope_kind()))` returns `Err(composition_refusal)` (on platform mismatch, unaccepted slot form, secret-backed or mismatched `SingleUseFormDescriptor`, privileged port `< MIN_UNPRIVILEGED_FIREWALL_PORT` under `UnprivilegedApplicationPrompt`, port range outside `admitted_port_envelope` or `max_explicit_range_ports`, unsupported `FirewallFinalityMode`, or missing `Compensable` companion forms).
//!   Decision: projects `required_reachability` from `SpecificIpv4` or `SpecificIpv6` `Ipv4PeerEndpoint::reachability` and `Ipv6PeerEndpoint::reachability` ([`protocol_products::swarm_locators`]) or `None` on host-wide scopes, maps `composition_refusal` via an exhaustive `match` across all `FirewallCompositionRefusal` variants to its exact `FirewallReceiptSlot` (`RuleSpec`, `PresenceAuthorization`, `CrossSlotRelation`, or `StagePlanParameters`), moves `admitted.envelope.into_unconsumed_presence_nonce()` into `FirewallError::from_pre_effect_refusal` (`FirewallPreEffectDisposition::ValueRefusal`, `FirewallPreEffectRefusalDetail::ReceiptFormRefusal { slot }`), and emits a structured error event inside the `firewall_port.call` `tracing` span.
//!   Dependency: `admit_firewall_composition` from [`crate::acceptance`], `Ipv4PeerEndpoint::reachability` and `Ipv6PeerEndpoint::reachability` from [`protocol_products::swarm_locators`], `PrincipalId::form_descriptor` from [`protocol_products::deployment_identity`], `ExecutionStageIdempotencyKey::execution_scope_kind` from [`boundary_wrappers::idempotency_primitives`], `FirewallInput::presence_single_use_form_descriptor` and `FirewallInvocationEnvelope::into_unconsumed_presence_nonce` from [`crate::port`], and `FirewallError::from_pre_effect_refusal` from [`crate::error`].
//!   Outcome: returns `Err(FirewallError)` (`ValueRefusal`, `ReceiptFormRefusal { slot }`, carrying any unconsumed `FirewallPresenceNonce`).
//! - `BRANCH-CALL-RESUME-ACCEPTANCE-REFUSED`: Condition: `deps.member(params.identifier)` returns `Some(registered)`, `admit_for_params` returns `Ok(admitted)` holding `FirewallInvocationEnvelope::ResumeByKey`, and across `PrincipalIdFormDescriptor::ALL` ([`protocol_products::deployment_identity`]) and `FirewallActivePresenceForm::ALL` ([`crate::declaration`]), zero `(params.plan_params.expected_rule_form(registered.identifier(), principal_form), active_presence.into_slot_form())` candidate passes `admit_firewall_composition` under `FirewallAcceptanceMode::ReceiptCheck` and `Some(admitted.execution_key.execution_scope_kind())`.
//!   Decision: refuses `ResumeByKey` stages whose `FirewallStagePlanParams` cannot satisfy the selected member's `FirewallMemberDeclaration` (including privileged port scope, `admitted_port_envelope`, `max_explicit_range_ports`, `supported_finality_modes`, `Compensable` companion forms, or accepted slot forms), maps the failing `FirewallCompositionRefusal` exhaustively to `FirewallReceiptSlot`, constructs `FirewallError::from_pre_effect_refusal` (`FirewallPreEffectDisposition::ValueRefusal`, `FirewallPreEffectRefusalDetail::ReceiptFormRefusal { slot }`, `unconsumed_presence_nonce: None`), and emits a structured error event inside the `firewall_port.call` `tracing` span.
//!   Dependency: `admit_firewall_composition` from [`crate::acceptance`], `PrincipalIdFormDescriptor::ALL` from [`protocol_products::deployment_identity`], `FirewallActivePresenceForm::ALL` and `FirewallStagePlanParams::expected_rule_form` from [`crate::declaration`], and `FirewallError::from_pre_effect_refusal` from [`crate::error`].
//!   Outcome: returns `Err(FirewallError)` (`ValueRefusal`, `ReceiptFormRefusal { slot }`, zero unconsumed presence nonce).
//! - `BRANCH-CALL-PORT-ERROR`: Condition: member lookup, `admit_for_params`, and `ReceiptCheck` `admit_firewall_composition` (`Fresh` or `ResumeByKey`) all succeed, and `registered.port_ref().invoke(admitted.params, FirewallPortPayload { idempotency_key: admitted.execution_key.into_stage_idempotency_key(), envelope: admitted.envelope }).await` returns `Err(port_error)`.
//!   Decision: records monotonic elapsed telemetry duration and emits a structured error event inside the `firewall_port.call` `tracing` span rendering `port_error.disposition().name()`, `port_error.cause_kind().name()`, optional `port_error.refusal_kind()` and `FirewallRefusalDetail`, `port_error.recovery_action().name()`, and descriptor-only `port_error.unconsumed_presence_slot_form()`, then propagates `port_error` unchanged without re-wrapping.
//!   Dependency: `IFirewallPort::invoke` from [`crate::port`], `ExecutionStageIdempotencyKey::into_stage_idempotency_key` from [`boundary_wrappers::idempotency_primitives`], `FirewallError` inspection accessors from [`crate::error`], and `tracing::Instrument::instrument`.
//!   Outcome: returns `Err(port_error)` unchanged, preserving opaque member error reference downcasting and any unconsumed `FirewallPresenceNonce`.
//! - `BRANCH-CALL-PORT-SUCCESS`: Condition: member lookup, `admit_for_params`, and `ReceiptCheck` `admit_firewall_composition` (`Fresh` or `ResumeByKey`) all succeed, and `registered.port_ref().invoke(...).await` returns `Ok(output)`.
//!   Decision: records monotonic elapsed telemetry duration and emits a structured success event inside the `firewall_port.call` `tracing` span rendering `output.output_form()`, `output.applied_status().name()`, `output.port_mapping_status().name()`, `output.consent_trace_disposition().name()`, and `output.settled_fencing_token()`, then returns `output` directly with zero per-function wrapper.
//!   Dependency: `IFirewallPort::invoke` and `FirewallOutput` getters from [`crate::port`], plus `tracing::Instrument::instrument`.
//!   Outcome: returns `Ok(FirewallOutput)`.
//!
//! Branches (`FirewallCallConstructionError::fmt` and `FirewallCallConstructionError::source`):
//! - `BRANCH-CALL-CONSTRUCTION-ERROR-DISPLAY-AND-SOURCE`: Condition: any `FirewallCallConstructionError` variant (`EmptyRegisteredMembers` or `MemberKeyIdentifierMismatch { map_key, declared_identifier }`) is formatted via `std::fmt::Display` or queried via `std::error::Error::source`.
//!   Decision: exhaustive `match` renders canonical `FirewallIdentifier::name()` spellings with zero raw secret or nonce bytes and returns `None` from `std::error::Error::source`. Dependency: `FirewallIdentifier::name` from [`crate::declaration`] and `std::fmt::Formatter::write_fmt`.
//!   Outcome: writes a secret-free diagnostic message (`std::fmt::Result`) and returns `None` for the lower error source.
//!
//! Branches (closed-set canonical `Ord` and `ALL` ordering, `name`, and `try_from_name` across `test-support` contract identifiers, plus `FirewallContractIdentifierError` diagnostics):
//! - `BRANCH-CONTRACT-CLOSED-SET-ORDER`: Condition: under `#[cfg(any(test, feature = "test-support"))]`, `ALL` on `FirewallContractDomain`, `FirewallProducerContractCheck`, `FirewallConsumerContractCheck`, and `FirewallBoundaryProbeKind` plus sample `FirewallProducerContractParams`, `FirewallProducerContractSuccessReturn`, `FirewallConsumerContractParams`, and `FirewallConsumerContractSuccessReturn` records are compared under `Ord` and inserted into `BTreeSet`.
//!   Decision: derived `Ord` ranks every unit closed set in strictly ascending `ALL` declaration order and orders contract parameter and summary records deterministically by declared field order. Dependency: `Ord::cmp`.
//!   Outcome: `ALL` and `BTreeSet` iteration orders match identically in strictly ascending order.
//! - `BRANCH-CONTRACT-IDENTIFIER-SPELLING`: Condition: under `#[cfg(any(test, feature = "test-support"))]`, any variant of `FirewallContractDomain`, `FirewallProducerContractCheck`, `FirewallConsumerContractCheck`, or `FirewallBoundaryProbeKind` is queried via `name(self)`.
//!   Decision: exhaustive `match` maps each closed variant to its distinct canonical lowercase snake-case `&'static str` spelling. Dependency: none.
//!   Outcome: returns the variant's distinct canonical static spelling.
//! - `BRANCH-CONTRACT-IDENTIFIER-ADMIT-KNOWN-NAME`: Condition: under `#[cfg(any(test, feature = "test-support"))]`, boundary `name` matches one canonical spelling in the target contract identifier's `ALL` slice.
//!   Decision: total spelling scan across `ALL` selects the unique variant owning `name`. Dependency: `<Identifier>::name`.
//!   Outcome: returns `Ok(variant)`.
//! - `BRANCH-CONTRACT-IDENTIFIER-REFUSE-UNKNOWN-NAME`: Condition: under `#[cfg(any(test, feature = "test-support"))]`, boundary `name` matches no spelling in the target contract identifier's `ALL` slice, or the resulting `FirewallContractIdentifierError` is formatted via `Display` and queried via `std::error::Error::source`.
//!   Decision: spelling scan exhausts `ALL` without a match and fails closed with `FirewallContractDomain`, rendering `domain.name()` secret-free in `Display` and returning `None` from `std::error::Error::source`. Dependency: `<Identifier>::name`, `FirewallContractDomain::name`, and `std::fmt::Formatter::write_fmt`.
//!   Outcome: returns `Err(FirewallContractIdentifierError::UnknownIdentifierName { domain, unrecognized_name: name.to_owned() })` with secret-free `Display` and `None` error source.
//!
//! Branches (`FirewallPresenceNonceSample::rebuild_nonce`, `#[cfg(any(test, feature = "test-support"))]`):
//! - `BRANCH-PRESENCE-SAMPLE-REBUILD-VALID`: Condition: `self.nonce_bytes.len() == self.active_form.declared_nonce_bytes()` and `self.nonce_bytes` contains at least one nonzero byte.
//!   Decision: reconstructs a fresh move-only `FirewallPresenceNonce` via `FirewallPresenceNonce::try_new(FirewallPresenceNonceConstructorParams { slot_form: self.active_form.into_slot_form(), nonce_bytes: self.nonce_bytes.clone() })`. Dependency: `FirewallActivePresenceForm::into_slot_form` and `FirewallPresenceNonce::try_new` from [`crate::declaration`].
//!   Outcome: returns `Ok(FirewallPresenceNonce)` wrapping a fresh move-only `SingleUseWrapper` from [`boundary_wrappers::single_use_wrapper`].
//! - `BRANCH-PRESENCE-SAMPLE-REBUILD-REFUSED`: Condition: `self.nonce_bytes.len() != self.active_form.declared_nonce_bytes()` or every byte of `self.nonce_bytes` equals `0_u8`.
//!   Decision: delegates length and non-zero validation to `FirewallPresenceNonce::try_new` and surfaces `FirewallDeclarationError` unchanged. Dependency: `FirewallActivePresenceForm::into_slot_form` and `FirewallPresenceNonce::try_new` from [`crate::declaration`].
//!   Outcome: returns `Err(FirewallDeclarationError)`.
//!
//! Branches (`run_firewall_producer_contract`, `#[cfg(any(test, feature = "test-support"))]`):
//! - `BRANCH-PRODUCER-CONTRACT-SAMPLE-COUNT-OUT-OF-BOUNDS`: Condition: `params.samples_per_form < MIN_FIREWALL_CONTRACT_SAMPLES_PER_FORM` (`1`) or `params.samples_per_form > MAX_FIREWALL_CONTRACT_SAMPLES_PER_FORM` (`64`).
//!   Decision: refuses zero or oversized per-form sample counts ahead of member lookup or `proptest` generator initialization. Dependency: none.
//!   Outcome: returns `Err(FirewallProducerContractError::SampleCountOutOfBounds { actual: params.samples_per_form, min: MIN_FIREWALL_CONTRACT_SAMPLES_PER_FORM, max: MAX_FIREWALL_CONTRACT_SAMPLES_PER_FORM })`.
//! - `BRANCH-PRODUCER-CONTRACT-UNREGISTERED-IDENTIFIER`: Condition: `params.samples_per_form` lies in `1..=64` and `deps.call_deps.member(params.identifier)` returns `None`.
//!   Decision: refuses running producer-contract verification against a `FirewallIdentifier` absent from `deps.call_deps`. Dependency: `FirewallCallDeps::member`.
//!   Outcome: returns `Err(FirewallProducerContractError::UnregisteredTargetIdentifier { identifier: params.identifier })`.
//! - `BRANCH-PRODUCER-CONTRACT-SAMPLE-GENERATION-REFUSED`: Condition: `params.samples_per_form` lies in `1..=64`, `params.identifier` is registered, and either a supplied `FirewallProducerRegressionCase` fails `FirewallPresenceNonceSample::rebuild_nonce` or synchronous `proptest` `Strategy::new_tree` sample batch construction fails.
//!   Decision: drops any `!Send` `proptest` `TestRunner` and `ValueTree` handles inside the synchronous generation block before returning a secret-free generation failure diagnostic. Dependency: `FirewallPresenceNonceSample::rebuild_nonce` and `arb_principal_id_for_form` from [`protocol_products::deployment_identity`].
//!   Outcome: returns `Err(FirewallProducerContractError::SampleGenerationFailed { detail })`.
//! - `BRANCH-PRODUCER-CONTRACT-CHECK-FAILED`: Condition: sample generation succeeds and either a replayed `FirewallProducerRegressionCase` (executed ahead of seeded samples) or a seeded sample across the member's accepted `(rule_form, presence_form, effect_mode)` combinations fails `AcceptedFreshConformity`, `OutputPrincipalReceiptDecode`, `OutputKeyedDigestDeterminism`, or `SettledResumeByKeyReplay`.
//!   Decision: reduces failing seeded samples to a minimal `FirewallProducerRegressionCase` without holding `!Send` `proptest` handles across `.await` and boxes `FirewallProducerContractFailureDetail` to keep `FirewallProducerContractError` `< 128` bytes. Dependency: `invoke_firewall`, `admit_firewall_composition` from [`crate::acceptance`], `FirewallOutput::verify_against_input_spec` and `FirewallOutput::keyed_digest` from [`crate::port`], `SecretWrapper::try_new` from [`boundary_wrappers::secret_wrapper`], and `PrincipalId::decode_receipt` from [`protocol_products::deployment_identity`].
//!   Outcome: returns `Err(FirewallProducerContractError::CheckFailed(Box<FirewallProducerContractFailureDetail>))`.
//! - `BRANCH-PRODUCER-CONTRACT-ALL-CHECKS-PASS`: Condition: every replayed regression case and every seeded sample across all accepted `(rule_form, presence_form, effect_mode)` combinations (with provisional `ApplyConsentedRule` state seeded ahead of `FinalizeProvisionalRule` and `CompensateRule` on `Compensable` members) passes fresh output conformity, `PrincipalId::decode_receipt`, `FirewallOutput::keyed_digest` determinism, and optional settled `ResumeByKey` replay.
//!   Decision: records checked counts across replayed regression cases, accepted combinations, fresh invocations, and settled `ResumeByKey` replays using checked `usize::saturating_add` counters. Dependency: `invoke_firewall`, `admit_firewall_composition` from [`crate::acceptance`], `FirewallOutput::verify_against_input_spec` and `FirewallOutput::keyed_digest` from [`crate::port`], `SecretWrapper::try_new` from [`boundary_wrappers::secret_wrapper`], and `PrincipalId::decode_receipt` from [`protocol_products::deployment_identity`].
//!   Outcome: returns `Ok(FirewallProducerContractSuccessReturn)`.
//!
//! Branches (`run_firewall_consumer_contract`, `#[cfg(any(test, feature = "test-support"))]`):
//! - `BRANCH-CONSUMER-CONTRACT-SAMPLE-COUNT-OUT-OF-BOUNDS`: Condition: `params.samples_per_form < MIN_FIREWALL_CONTRACT_SAMPLES_PER_FORM` (`1`) or `params.samples_per_form > MAX_FIREWALL_CONTRACT_SAMPLES_PER_FORM` (`64`).
//!   Decision: refuses zero or oversized per-form sample counts ahead of member lookup or `proptest` generator initialization. Dependency: none.
//!   Outcome: returns `Err(FirewallConsumerContractError::SampleCountOutOfBounds { actual: params.samples_per_form, min: MIN_FIREWALL_CONTRACT_SAMPLES_PER_FORM, max: MAX_FIREWALL_CONTRACT_SAMPLES_PER_FORM })`.
//! - `BRANCH-CONSUMER-CONTRACT-UNREGISTERED-IDENTIFIER`: Condition: `params.samples_per_form` lies in `1..=64` and `deps.call_deps.member(params.identifier)` returns `None`.
//!   Decision: refuses running consumer-contract verification against a `FirewallIdentifier` absent from `deps.call_deps`. Dependency: `FirewallCallDeps::member`.
//!   Outcome: returns `Err(FirewallConsumerContractError::UnregisteredTargetIdentifier { identifier: params.identifier })`.
//! - `BRANCH-CONSUMER-CONTRACT-SAMPLE-GENERATION-REFUSED`: Condition: `params.samples_per_form` lies in `1..=64`, `params.identifier` is registered, and either a supplied `FirewallConsumerRegressionCase` fails `FirewallPresenceNonceSample::rebuild_nonce` or synchronous `proptest` sample batch generation over `arb_principal_id_for_form` and `arb_malformed_principal_id` fails.
//!   Decision: drops `!Send` `proptest` handles inside the synchronous generation block before returning a secret-free generation failure diagnostic. Dependency: `FirewallPresenceNonceSample::rebuild_nonce`, `arb_principal_id_for_form`, and `arb_malformed_principal_id` from [`protocol_products::deployment_identity`].
//!   Outcome: returns `Err(FirewallConsumerContractError::SampleGenerationFailed { detail })`.
//! - `BRANCH-CONSUMER-CONTRACT-CHECK-FAILED`: Condition: sample generation succeeds and any replayed `FirewallConsumerRegressionCase` (executed first), accepted combination (`AcceptedCombinationSucceeds`), unselected identifier (`UnselectedIdentifierRefused`), unaccepted `FirewallRuleFormDescriptor` or `FirewallFinalityMode` (`UnacceptedRuleFormRefused`), unaccepted `FirewallPresenceSlotFormDescriptor` (`UnacceptedPresenceFormRefused`), cross-slot presence violation (`CrossSlotViolationRefused`), at-bound or out-of-bound probe (`AtDeclaredBoundSucceeds`, `OutsideDeclaredBoundRefused`), `arb_malformed_principal_id` corrupt `PrincipalId` encoding (`MalformedPrincipalValueRefused`), or invalid `SagaRun`, execution-scope, or read-only `ResumeByKey` payload (`InvalidKeyOrEnvelopeRefused`) violates its expected outcome or fails constant-time `FirewallError::into_unconsumed_presence_nonce` recovery.
//!   Decision: reduces failing seeded probes to a minimal `FirewallConsumerRegressionCase` without holding `!Send` `proptest` handles across `.await` and boxes `FirewallConsumerContractFailureDetail` to keep `FirewallConsumerContractError` `< 128` bytes. Dependency: `invoke_firewall`, `FirewallError::into_unconsumed_presence_nonce` from [`crate::error`], `FirewallPresenceNonce::eq` from [`crate::declaration`], and `arb_malformed_principal_id` from [`protocol_products::deployment_identity`].
//!   Outcome: returns `Err(FirewallConsumerContractError::CheckFailed(Box<FirewallConsumerContractFailureDetail>))`.
//! - `BRANCH-CONSUMER-CONTRACT-ALL-CHECKS-PASS`: Condition: every replayed regression case, accepted combination, unselected identifier refusal, unaccepted descriptor refusal, cross-slot refusal, at-bound and outside-bound probe across `FirewallBoundaryProbeKind`, malformed `PrincipalId` value refusal, and invalid key or envelope refusal succeeds with intact unconsumed `FirewallPresenceNonce` recovery on every refusal.
//!   Decision: tallies verified counts across replayed regression cases, accepted cases, unaccepted descriptor refusals, boundary probes, and malformed value refusals using `usize::saturating_add`. Dependency: `invoke_firewall`, `FirewallError::into_unconsumed_presence_nonce` from [`crate::error`], `arb_principal_id_for_form` and `arb_malformed_principal_id` from [`protocol_products::deployment_identity`], and `Ipv4PeerEndpoint` / `Ipv6PeerEndpoint` from [`protocol_products::swarm_locators`].
//!   Outcome: returns `Ok(FirewallConsumerContractSuccessReturn)`.
//!
//! Branches (`FirewallProducerContractError` and `FirewallConsumerContractError` `Display` and `std::error::Error::source`, `#[cfg(any(test, feature = "test-support"))]`):
//! - `BRANCH-CONTRACT-ERROR-DISPLAY-AND-SOURCE`: Condition: any variant of `FirewallProducerContractError` or `FirewallConsumerContractError` is formatted via `std::fmt::Display` or queried via `std::error::Error::source`.
//!   Decision: exhaustive `match` formats canonical `FirewallIdentifier::name()`, `FirewallProducerContractCheck::name()`, `FirewallConsumerContractCheck::name()`, optional `FirewallBoundaryProbeKind::name()`, sample count bounds, and secret-free failure diagnostics without reading raw secret or nonce bytes, and returns `None` from `std::error::Error::source`. Dependency: `FirewallIdentifier::name` from [`crate::declaration`], `FirewallProducerContractCheck::name`, `FirewallConsumerContractCheck::name`, `FirewallBoundaryProbeKind::name`, and `std::fmt::Formatter::write_fmt`.
//!   Outcome: writes a secret-free diagnostic message (`std::fmt::Result`) and returns `None` for the lower error source.

#[cfg(any(test, feature = "test-support"))]
mod consumer_boundary_probes;
#[cfg(any(test, feature = "test-support"))]
mod consumer_contract;
#[cfg(any(test, feature = "test-support"))]
mod consumer_probes;
#[cfg(any(test, feature = "test-support"))]
mod contract_identifiers;
#[cfg(any(test, feature = "test-support"))]
mod contract_malformed;
#[cfg(any(test, feature = "test-support"))]
mod contract_samples;
mod deps_and_payload;
mod dispatch;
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
mod test_consumer_contract;
#[cfg(test)]
mod test_contract_types;
#[cfg(test)]
mod test_harness;
#[cfg(test)]
mod test_invoke;
#[cfg(test)]
mod test_invoke_acceptance;
#[cfg(test)]
mod test_invoke_outcomes;
#[cfg(test)]
mod test_producer_contract;

#[cfg(any(test, feature = "test-support"))]
pub use self::consumer_contract::run_firewall_consumer_contract;
pub use self::dispatch::invoke_firewall;
#[cfg(any(test, feature = "test-support"))]
pub use self::interface::{
    FIREWALL_CONTRACT_DEFAULT_SEED, FIREWALL_CONTRACT_DIGEST_KEY, FirewallBoundaryProbeKind,
    FirewallBoundaryProbeKindAdmissionReturn, FirewallConsumerContractCheck,
    FirewallConsumerContractCheckAdmissionReturn, FirewallConsumerContractDeps,
    FirewallConsumerContractError, FirewallConsumerContractFailureDetail,
    FirewallConsumerContractFuture, FirewallConsumerContractParams,
    FirewallConsumerContractPayload, FirewallConsumerContractReturn,
    FirewallConsumerContractSuccessReturn, FirewallConsumerRegressionCase,
    FirewallConsumerRegressionSubject, FirewallContractDomain,
    FirewallContractDomainAdmissionReturn, FirewallContractIdentifierError,
    FirewallPresenceNonceSample, FirewallProducerContractCheck,
    FirewallProducerContractCheckAdmissionReturn, FirewallProducerContractDeps,
    FirewallProducerContractError, FirewallProducerContractFailureDetail,
    FirewallProducerContractFuture, FirewallProducerContractParams,
    FirewallProducerContractPayload, FirewallProducerContractReturn,
    FirewallProducerContractSuccessReturn, FirewallProducerRegressionCase,
    MAX_FIREWALL_CONTRACT_SAMPLES_PER_FORM, MIN_FIREWALL_CONTRACT_SAMPLES_PER_FORM,
    RunFirewallConsumerContractFn, RunFirewallProducerContractFn,
};
pub use self::interface::{
    FirewallCallConstructionError, FirewallCallDeps, FirewallCallDepsConstructorParams,
    FirewallCallDepsReturn, FirewallCallFuture, FirewallCallParams, FirewallCallPayload,
    FirewallCallReturn, FirewallPortHandle, FirewallRegisteredMember, FirewallRegisteredMemberMap,
    FirewallRegisteredMemberParams, InvokeFirewallFn,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock::{
    FirewallCallDepsConstructorParamsOverrides, FirewallCallParamsOverrides,
    FirewallCallPayloadOverrides, FirewallConsumerContractDepsOverrides,
    FirewallConsumerContractFailureDetailOverrides, FirewallConsumerContractParamsOverrides,
    FirewallConsumerContractPayloadOverrides, FirewallConsumerContractSuccessReturnOverrides,
    FirewallConsumerRegressionCaseOverrides, FirewallPresenceNonceSampleOverrides,
    FirewallProducerContractDepsOverrides, FirewallProducerContractFailureDetailOverrides,
    FirewallProducerContractParamsOverrides, FirewallProducerContractPayloadOverrides,
    FirewallProducerContractSuccessReturnOverrides, FirewallProducerRegressionCaseOverrides,
    FirewallRegisteredMemberParamsOverrides, build_firewall_call_deps,
    build_firewall_call_deps_constructor_params, build_firewall_call_params,
    build_firewall_call_payload, build_firewall_consumer_contract_deps,
    build_firewall_consumer_contract_failure_detail, build_firewall_consumer_contract_params,
    build_firewall_consumer_contract_payload, build_firewall_consumer_contract_success_return,
    build_firewall_consumer_regression_case, build_firewall_presence_nonce_sample,
    build_firewall_producer_contract_deps, build_firewall_producer_contract_failure_detail,
    build_firewall_producer_contract_params, build_firewall_producer_contract_payload,
    build_firewall_producer_contract_success_return, build_firewall_producer_regression_case,
    build_firewall_registered_member, build_firewall_registered_member_params,
    mock_invoke_firewall, mock_run_firewall_consumer_contract, mock_run_firewall_producer_contract,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::producer_contract::run_firewall_producer_contract;
