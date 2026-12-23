//! Single `cipher-port` family call entrypoint and `test-support` related-input form generators plus reusable producer and consumer contract test runners over [`crate::declaration`], [`crate::error`], [`crate::port`], [`crate::acceptance`], [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`boundary_wrappers::idempotency_primitives`], [`protocol_products::deployment_identity`], [`protocol_products::piece_geometry`], [`protocol_products::capsule_and_key_forms`], and [`protocol_products::compatibility_suite`].
//!
//! This entry folder of `cipher-port` has zero concrete, adapter, algebraic-capability, OS process-boundary, or vendor dependencies and owns the sole family call entrypoint (`call_cipher`) through which `plan-orchestrator` and stage concretes invoke constructed `ICipherPort` members keyed by `CipherIdentifier` without receiving or naming any concrete package.
//! Behind `#[cfg(any(test, feature = "test-support"))]`, it also owns deterministic multi-sample related four-slot call-input generators, persisted regression-case replay records, and the reusable four-slot producer and consumer contract test runners (`run_cipher_producer_contract` and `run_cipher_consumer_contract`) executed in `cipher-port`'s unit tests and in each concrete cipher package's integration tests.
//! It binds `CipherIdentifier`, `CipherMemberDeclaration`, `CipherPlanParams`, `CipherOperation`, `CipherIvCustodyMode`, `CipherKeyCustodyMode`, `CipherInputSlot`, `CipherEffectPosture`, `CipherIvFormDescriptor`, `CipherIvSlotFormDescriptor`, `CipherKeySlotFormDescriptor`, `CipherSliceFormDescriptor`, `CipherCounterWindow`, `CipherIvProduct`, move-only `SingleUseCipherIvProduct`, `CipherSliceProduct`, `CipherDeclarationError`, and `arb_*` / `arb_malformed_*` strategies from [`crate::declaration`].
//! It binds `CipherDisposition`, `CipherRefusalKind`, `CipherRefusalDetail`, `CipherReceiptRefusalReason`, `CipherValueRefusalCause`, `CipherValidErrorParams`, move-only `CipherRecoveredSingleUseInputs`, and total infallible `CipherError::from_valid` from [`crate::error`], `ICipherPort`, `CipherPortParams`, `CipherPortPayload`, `CipherPortReturn`, `CipherInvocationEnvelope`, `CipherInput`, `CipherIvSlotInput`, `CipherKeySlotInput`, and `CipherOutput` from [`crate::port`], and `accept_cipher_forms`, `AcceptCipherFormsDeps`, `AcceptCipherFormsParams`, `AcceptCipherFormsPayload`, `CipherAcceptedOutputForms`, and `CipherCompositionRefusal` from [`crate::acceptance`].
//! It further binds memory-only `SecretMaterialKind::PieceGroupKey` (`SecretCustodyClass::MemoryOnly`), `SecretFormDescriptor`, and `SecretWrapper` custody from [`boundary_wrappers::secret_wrapper`], move-only `SingleUseFormDescriptor`, `SingleUseCommitMode::OutputEmission`, `SingleUseCommitReceipt`, `PublicSingleUseMaterialKind::PayloadCipherIv`, and `SingleUseWrapper` consumption invariants from [`boundary_wrappers::single_use_wrapper`], and `StageIdempotencyKey` plus `IdempotencyScopeKind` correlation primitives from [`boundary_wrappers::idempotency_primitives`].
//! Across shared protocol products, it binds non-zero `bytes64` `DeploymentId` and `DeploymentIdFormDescriptor` from [`protocol_products::deployment_identity`], `CounterLayout`, `PieceGeometry`, `PieceGeometryProduct`, `PieceGeometryForm`, `GroupIndex`, `AES_CTR_64_64_MAX_ADDRESSABLE_BYTES`, and `arb_*` / `arb_malformed_*` geometry generators from [`protocol_products::piece_geometry`], `PieceGroupKeyFormDescriptor`, `PieceGroupKeyProduct`, move-only `SingleUsePieceGroupKeyProduct`, `AES_256_PIECE_GROUP_KEY_BYTES`, and `arb_*` / `arb_malformed_*` key generators from [`protocol_products::capsule_and_key_forms`], and `SuitePayloadCipherIdentifier`, `PayloadCipherIv`, and `AES_CTR_64_IV_BYTES` from [`protocol_products::compatibility_suite`].
//!
//! Requirements:
//! - `CR-01`
//!
//! Architectural surface and owned types in `interface.rs` (with zero shared prefix or suffix across every closed enum's variants):
//! - Named collaborator-handle, member-map, payload, return, and signature aliases:
//!   - `CipherPortHandle` (`std::sync::Arc<dyn ICipherPort>` over `ICipherPort` from [`crate::port`]), typing a thread-safe dynamically dispatchable port handle constructed once post-fold at a composition root and shared across stage and inner-call `CipherCallDeps` without concrete leakage (distinct from uniquely owned errors and secret or single-use wrappers, which forbid `Arc` and `Rc`).
//!   - `CipherMemberMap` (`std::collections::BTreeMap<CipherIdentifier, CipherPortHandle>` keyed by `CipherIdentifier` from [`crate::declaration`]), storing constructed members in deterministic derived `Ord` order rather than `HashMap` so member enumeration and diagnostic formatting remain reproducible across runs.
//!   - `CipherCallPayload` (`pub type CipherCallPayload = CipherPortPayload;` from [`crate::port`]), reusing `CipherPortPayload` (`pub idempotency_key: StageIdempotencyKey`, `pub envelope: CipherInvocationEnvelope`) so `call_cipher` inspects borrowed `&CipherInput` slot form descriptors ahead of dispatch and moves `SingleUsePieceGroupKeyProduct` and `SingleUseCipherIvProduct` custody directly into `ICipherPort::invoke` without repacking or copying.
//!   - `CipherCallReturn` (`pub type CipherCallReturn = CipherPortReturn;` from [`crate::port`], `Result<CipherOutput, CipherError>`), returning `CipherOutput` or `CipherError` synchronously and directly with no per-function `<Fn>SuccessReturn` or `<Fn>ErrorReturn` wrapper because every `cipher-port` member is a deterministic in-process concrete (`CipherEffectPosture::PureInProcessTransform` in [`crate::declaration`]).
//!   - `CipherCallFn` (`pub type CipherCallFn = fn(&CipherCallDeps, CipherCallParams, CipherCallPayload) -> CipherCallReturn;`), naming the trusted four-slot standalone signature of `call_cipher`.
//! - Production four-slot dependency and parameter structs (`Send + Sync + 'static`):
//!   - `CipherCallDeps` (`Clone`, `pub members: CipherMemberMap`), holding only the constructed `ICipherPort` handles `call_cipher` dispatches to and implementing `std::fmt::Debug` over the ordered `CipherIdentifier::name` spellings of `self.members.keys()` so `ICipherPort` in [`crate::port`] requires no `Debug` supertrait bound on concretes.
//!   - `CipherCallParams` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; `pub identifier: CipherIdentifier`, `pub plan_params: CipherPlanParams` from [`crate::declaration`]), pairing the selected `CipherIdentifier` resolved against `deps.members` with the fold-admitted `CipherPlanParams` (`operation`, `counter_layout`, `iv_custody_mode`, `key_custody_mode`) forwarded as `CipherPortParams { plan_params: params.plan_params }` to `ICipherPort::invoke`.
//! - Primary family call entrypoint `pub fn call_cipher(deps: &CipherCallDeps, params: CipherCallParams, payload: CipherCallPayload) -> CipherCallReturn`:
//!   - Executes inside a `tracing` span via the direct workspace instrumentation facade carrying the run correlation key (`payload.idempotency_key.correlation_id()`), stage scope and stage identity digest (`payload.idempotency_key.scope_kind().name()`, `payload.idempotency_key.stage_identity_digest()`), member identifier (`params.identifier.name()`), and planned operation (`params.plan_params.operation.name()`).
//!   - Emits a structured `tracing` outcome event inside that span carrying elapsed telemetry nanoseconds (`#[cfg(not(target_arch = "wasm32"))]` `std::time::Instant::now().elapsed().as_nanos()` and `#[cfg(target_arch = "wasm32")]` `0_u128` so `wasm32` targets never panic, measured strictly for telemetry and never read by domain branching or `CipherCallReturn`) together with emitted output form-descriptor `name()` spellings on `Ok` or `error.disposition().name()`, `error.cause_kind().name()`, `error.refusal_kind().map(CipherRefusalKind::name)`, secret-free `error.refusal_detail()` diagnostics, and unconsumed single-use form descriptors on `Err` (never raw secret or slice bytes).
//!   - Checks member registration (`deps.members.get(&params.identifier)`), refuses `CipherInvocationEnvelope::ResumeByKey` fail-closed under `CipherEffectPosture::PureInProcessTransform` (which holds zero durable idempotency store custody), and runs `accept_cipher_forms` from [`crate::acceptance`] over borrowed `&CipherInput` slot form descriptors (`suite_expectations: None`, `dag_provenance: None`, `declared_key_secret_form: None`, `declared_key_single_use_form: None`) ahead of moving `payload` into `member.invoke`.
//!   - Running every family-call gate before moving `payload` guarantees every pre-dispatch `ValueRefusal` extracts all unconsumed `SingleUsePieceGroupKeyProduct` and `SingleUseCipherIvProduct` wrappers by move from `payload.envelope` into `CipherRecoveredSingleUseInputs` and constructs `CipherError` infallibly via `CipherError::from_valid(CipherValidErrorParams::ValueRefusal { .. })` from [`crate::error`] in panic-free Rust, while avoiding post-dispatch `Ok(CipherOutput)` rejection after `member.invoke` has already committed move-only single-use wrappers (leaving output-form and commit-receipt verification to `CipherSliceProduct::try_new`, `SingleUseWrapper::commit`, and `run_cipher_producer_contract`).
//! - Behind `#[cfg(any(test, feature = "test-support"))]` across `interface.rs` and `mock.rs`:
//!   - Production-surface builders and function mock: `CipherCallDepsOverrides` (`#[derive(Default)]`, `pub members: Option<CipherMemberMap>`) and `build_cipher_call_deps` (defaulting `members` to an empty `CipherMemberMap`), `CipherCallParamsOverrides` (`#[derive(Default)]`) and `build_cipher_call_params` (defaulting to `CipherIdentifier::Aes256Ctr` and `build_cipher_plan_params(Default::default())` from [`crate::declaration`]), and `mock_call_cipher` implementing `CipherCallFn` by returning `Ok(build_cipher_output(Default::default()))` from [`crate::port`].
//!   - Related four-slot call-input form generators and secret-free persisted regression records:
//!     - `RelatedCipherCallSampleSpec` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Hash`; holding `identifier`, `plan_params`, `piece_geometry_form`, `piece_geometry`, `deployment_id`, `initialization_vector`, `group_index`, `group_byte_offset`, `starting_block_index`, `is_final_deployment_slice`, `slice_byte_length`, `sample_seed: u64`, and `idempotency_key`, with `RelatedCipherCallSampleSpecOverrides` and `build_related_cipher_call_sample_spec`).
//!     - Move-only `RelatedCipherCallSample` (`Debug`, `!Clone`, `!Copy`, `PartialEq`, `Eq`, `Send + Sync + 'static`; holding `pub spec: RelatedCipherCallSampleSpec`, `pub params: CipherCallParams`, `pub payload: CipherCallPayload`, and `pub counter_window: CipherCounterWindow`, with `RelatedCipherCallSampleOverrides` and `build_related_cipher_call_sample`).
//!     - Materializing fresh move-only `SingleUsePieceGroupKeyProduct` and `SingleUseCipherIvProduct` instances from a secret-free deterministic `sample_seed: u64` and validated geometry parameters keeps `CipherContractRegressionCase`, `CipherProducerContractError`, and `CipherConsumerContractError` `Clone`-compatible (on specs/cases), `PartialEq + Eq`, and completely free of raw secret bytes while enabling multi-consumption encrypt-then-decrypt round-trip checks, seekable random-access sub-slice checks, and constant-time equality assertions against expected unconsumed `CipherRecoveredSingleUseInputs`.
//!     - Named `proptest` strategy aliases `RelatedCipherCallSampleSpecStrategy` (`proptest::strategy::BoxedStrategy<RelatedCipherCallSampleSpec>`) and `RelatedCipherCallSampleStrategy` (`proptest::strategy::BoxedStrategy<RelatedCipherCallSample>`) backed by `arb_related_cipher_call_sample_spec_for_plan`, `arb_related_cipher_call_sample_spec`, `arb_related_cipher_call_sample_for_plan`, and `arb_related_cipher_call_sample`.
//!     - Those strategies span every accepted `PieceGeometryForm` variant, every admitted `(CipherOperation, CipherIvCustodyMode, CipherKeyCustodyMode)` combination, boundary extremes (`1`-byte and `1..=15`-byte keystream-truncated final deployment slices, `16`-byte single block, `16 KiB` classical and multi-piece post-quantum group boundaries, and `u64::MAX` `SixtyFourIvSixtyFour` `2^68`-byte maximum-valid counter), and seeded interior ranges, paired with `CipherContractRegressionCase` (`pub spec: RelatedCipherCallSampleSpec`, `pub corrupted_slot: Option<CipherInputSlot>`, `pub corruption_seed: u64`, `CipherContractRegressionCaseOverrides`, `build_cipher_contract_regression_case`).
//!   - Reusable four-slot producer contract runner `run_cipher_producer_contract(deps: &CipherProducerContractDeps, params: CipherProducerContractParams, payload: CipherProducerContractPayload) -> CipherProducerContractReturn` (`CipherProducerContractFn`, `mock_run_cipher_producer_contract`):
//!     - Closed check identifier `CipherProducerContractCheck` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; `MultiUseEncryptOutputConformance`, `SingleUseKeyEncryptCommit`, `SingleUseIvEncryptCommitAndSuccessor`, `SingleUseBothEncryptCommit`, `MultiUseDecryptOutputConformance`, `SingleUseKeyDecryptCommit`, `EncryptDecryptRoundTrip`, `SeekableSubSliceConsistency`), exposing `ALL` (`[Self; 8]`), `const fn name(self) -> &'static str`, and `std::fmt::Display`.
//!     - `CipherProducerContractDeps` (`Clone`, custom `Debug`; `pub member: CipherPortHandle`) built via `CipherProducerContractDepsOverrides` (`#[derive(Default)]`) and `build_cipher_producer_contract_deps(member: CipherPortHandle, overrides: CipherProducerContractDepsOverrides)`, taking `member: CipherPortHandle` as a handed leading parameter ahead of `overrides` because `Arc<dyn ICipherPort>` has no `Default` and `cipher-port` owns zero concrete or `port_substitute`.
//!     - `CipherProducerContractParams` (`pub identifier: CipherIdentifier`, `pub proptest_cases: u32`), `CipherProducerContractPayload` (`pub regression_cases: Vec<CipherContractRegressionCase>`, wire-ordered replay sequence), and `CipherProducerContractSuccessReturn` (`pub cases_verified: u64`), each with `*Overrides` and `build_*` builders.
//!     - Uniquely owned secret-free violation error `CipherProducerContractError` (`Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`, zero `Arc` or `Rc` and zero raw secret bytes, carrying `check: CipherProducerContractCheck` and `minimized_regression: Box<CipherContractRegressionCase>`): `UnexpectedCallRefusal`, `EmittedFormMismatch`, `OutputReceiptDecodeFailed`, `InheritedMetadataOrLengthViolation`, `SingleUseCommitOrCommittedIvViolation`, and `RoundTripOrSeekableMismatch`.
//!   - Reusable four-slot consumer contract runner `run_cipher_consumer_contract(deps: &CipherConsumerContractDeps, params: CipherConsumerContractParams, payload: CipherConsumerContractPayload) -> CipherConsumerContractReturn` (`CipherConsumerContractFn`, `mock_run_cipher_consumer_contract`):
//!     - Closed check identifier `CipherConsumerContractCheck` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; `AcceptedFormsAndExactBounds`, `UnselectedMemberRefusal`, `ResumeByKeyEnvelopeRefusal`, `UnacceptedDescriptorAndCustodyRefusal`, `CrossSlotIdentityAndGroupMismatch`, `OutOfBoundsAlignmentAndCounterOverflow`, `MalformedProductValueRefusal`, `SingleUsePreEffectMoveRecovery`), exposing `ALL` (`[Self; 8]`), `const fn name(self) -> &'static str`, and `std::fmt::Display`.
//!     - `CipherConsumerContractDeps` (`Clone`, custom `Debug`; `pub member: CipherPortHandle`) built via `CipherConsumerContractDepsOverrides` (`#[derive(Default)]`) and `build_cipher_consumer_contract_deps(member: CipherPortHandle, overrides: CipherConsumerContractDepsOverrides)` (taking `member: CipherPortHandle` as a handed leading parameter ahead of `overrides`), `CipherConsumerContractParams` (`pub identifier: CipherIdentifier`, `pub proptest_cases: u32`), `CipherConsumerContractPayload` (`pub regression_cases: Vec<CipherContractRegressionCase>`, wire-ordered replay sequence), and `CipherConsumerContractSuccessReturn` (`pub cases_verified: u64`), each with `*Overrides` and `build_*` builders.
//!     - Uniquely owned secret-free violation error `CipherConsumerContractError` (`Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`, zero `Arc` or `Rc` and zero raw secret bytes, carrying `check: CipherConsumerContractCheck` and `minimized_regression: Box<CipherContractRegressionCase>`): `AcceptedSampleRefused`, `InvalidSampleAccepted`, `UnexpectedDisposition`, `UnexpectedRefusalKind`, and `SingleUseRecoveryMismatch`.
//!
//! Branches (`CipherCallDeps::fmt`, and `#[cfg(any(test, feature = "test-support"))]` `CipherProducerContractDeps::fmt` and `CipherConsumerContractDeps::fmt`):
//! - `BRANCH-CALL-DEPS-DEBUG-IDENTIFIERS`: Condition: `CipherCallDeps` (or `CipherProducerContractDeps` / `CipherConsumerContractDeps` under `#[cfg(any(test, feature = "test-support"))]`) is formatted via `std::fmt::Debug`.
//!   Decision: renders the registered `CipherIdentifier::name` spellings of `self.members.keys()` in deterministic ascending `BTreeMap` `Ord` order (and a static `"Arc<dyn ICipherPort>"` handle marker on contract-runner `deps`) without reading concrete state or requiring `Debug` on `ICipherPort`.
//!   Dependency: `BTreeMap::keys`, `CipherIdentifier::name` from [`crate::declaration`], and `std::fmt::Formatter::debug_struct`.
//!   Outcome: writes secret-free deterministic `Debug` output and returns `std::fmt::Result`.
//!
//! Branches (`call_cipher`):
//! - `BRANCH-CALL-UNSELECTED-IDENTIFIER`: Condition: `deps.members.get(&params.identifier)` returns `None` (`params.identifier` is absent from `deps.members`), across either `CipherInvocationEnvelope::Fresh` (with any multi-use or move-only single-use IV and key combination) or `CipherInvocationEnvelope::ResumeByKey`.
//!   Decision: member-selection lookup refuses unconstructed or unselected `CipherIdentifier` values before inspecting slot forms or invoking any port and moves any `SingleUsePieceGroupKeyProduct` and `SingleUseCipherIvProduct` wrappers out of `payload.envelope` into `CipherRecoveredSingleUseInputs` with zero secret copies.
//!   Dependency: `BTreeMap::get`, `CipherError::from_valid` from [`crate::error`], and `tracing` span and outcome-event instrumentation.
//!   Outcome: emits a structured error outcome event inside the family-call span and returns `Err(CipherError)` constructed via `CipherError::from_valid(CipherValidErrorParams::ValueRefusal { cause: CipherValueRefusalCause::UnselectedIdentifier { identifier: params.identifier }, unconsumed_inputs })`.
//! - `BRANCH-CALL-RESUME-BY-KEY-REFUSED`: Condition: `deps.members.get(&params.identifier)` returns `Some(_)`, `params.identifier.declaration().effect_posture()` matches `CipherEffectPosture::PureInProcessTransform` (`!performs_irreversible_effect()`), and `payload.envelope` is `CipherInvocationEnvelope::ResumeByKey`.
//!   Decision: exhaustive `match` on `CipherEffectPosture::PureInProcessTransform` refuses key-only resumption fail-closed ahead of member dispatch because pure in-process cipher concretes hold zero durable idempotency store custody.
//!   Dependency: `BTreeMap::get`, `CipherIdentifier::declaration` and `CipherEffectPosture::performs_irreversible_effect` from [`crate::declaration`], `CipherError::from_valid` from [`crate::error`], and `tracing` span and outcome-event instrumentation.
//!   Outcome: emits a structured error outcome event inside the family-call span and returns `Err(CipherError)` constructed via `CipherError::from_valid(CipherValidErrorParams::ValueRefusal { cause: CipherValueRefusalCause::KeyPayloadMismatch, unconsumed_inputs })` with empty `CipherRecoveredSingleUseInputs`.
//! - `BRANCH-CALL-RECEIPT-FORM-REFUSED`: Condition: `deps.members.get(&params.identifier)` returns `Some(_)`, `payload.envelope` is `CipherInvocationEnvelope::Fresh(ref input)`, and pre-decode `accept_cipher_forms` over `(params.identifier.declaration(), params.plan_params)` and borrowed `input` slot form descriptors (`suite_expectations: None`, `dag_provenance: None`, `declared_key_secret_form: None`, `declared_key_single_use_form: None`) returns `Err(refusal)`.
//!   Decision: pre-decode family acceptance gate rejects unsupported counter layouts, unaccepted geometry/IV/key/slice descriptors, `SingleUseAllocation` IV custody on `CipherOperation::Decrypt`, IV or key custody-mode disagreements with `params.plan_params`, single-use IV wrapper form mismatches, and operation input-slice payload-kind mismatches before any `decode_receipt` or `ICipherPort::invoke` call, exhaustively maps `CipherCompositionRefusal` onto `CipherValueRefusalCause::ReceiptFormRefusal { slot, reason }` with zero wildcard arms, and extracts all unconsumed single-use key and IV wrappers by move from `payload.envelope`.
//!   Dependency: `BTreeMap::get`, `CipherIdentifier::declaration`, `CipherIvSlotFormDescriptor::resolve`, `CipherKeySlotFormDescriptor::resolve`, and `CipherPlanParams` projections from [`crate::declaration`], `PieceGeometryProduct::form` from [`protocol_products::piece_geometry`], `PieceGroupKeyProduct::form_descriptor` and `SingleUsePieceGroupKeyProduct::form_descriptor` from [`protocol_products::capsule_and_key_forms`], `accept_cipher_forms` from [`crate::acceptance`], `CipherError::from_valid` from [`crate::error`], and `tracing` span and outcome-event instrumentation.
//!   Outcome: emits a structured error outcome event inside the family-call span and returns `Err(CipherError)` constructed via `CipherError::from_valid(CipherValidErrorParams::ValueRefusal { cause: CipherValueRefusalCause::ReceiptFormRefusal { slot, reason }, unconsumed_inputs })` carrying every submitted single-use key and IV wrapper unconsumed by move.
//! - `BRANCH-CALL-MEMBER-REFUSAL-PROPAGATED`: Condition: `deps.members.get(&params.identifier)` returns `Some(member)`, `payload.envelope` is `CipherInvocationEnvelope::Fresh(_)`, pre-decode `accept_cipher_forms` returns `Ok(_)`, and `member.invoke(CipherPortParams { plan_params: params.plan_params }, payload)` returns `Err(error)`.
//!   Decision: surfaces the member's `CipherError` completely unchanged, preserving its `CipherDisposition`, `CipherCause` (downcastable `MemberSource` or `FamilyRefusal` across malformed encodings, cross-slot `DeploymentId` or `GroupIndex` mismatches, `16`-byte alignment or group-boundary violations, and checked `64`-bit counter or `2^68` extent overflows), and any unconsumed `CipherRecoveredSingleUseInputs`.
//!   Dependency: `BTreeMap::get`, `accept_cipher_forms` from [`crate::acceptance`], `ICipherPort::invoke` from [`crate::port`], and `tracing` span and outcome-event instrumentation.
//!   Outcome: emits a structured error outcome event inside the family-call span carrying elapsed telemetry nanoseconds and secret-free disposition, cause, refusal-detail, and unconsumed single-use form-descriptor fields, and returns `Err(error)` unchanged.
//! - `BRANCH-CALL-DISPATCH-SUCCESS`: Condition: `deps.members.get(&params.identifier)` returns `Some(member)`, `payload.envelope` is `CipherInvocationEnvelope::Fresh(_)`, pre-decode `accept_cipher_forms` returns `Ok(_)`, and `member.invoke(CipherPortParams { plan_params: params.plan_params }, payload)` returns `Ok(output)`.
//!   Decision: records secret-free emitted output form-descriptor spellings (`output.output_slice.form_descriptor().name()` and `output.committed_cipher_iv.as_ref().map(|iv| iv.form_descriptor().name())`) and single-use commit-receipt presence inside the family-call span and returns `output` directly without post-commit rejection.
//!   Dependency: `BTreeMap::get`, `accept_cipher_forms` from [`crate::acceptance`], `ICipherPort::invoke` from [`crate::port`], and `tracing` span and outcome-event instrumentation.
//!   Outcome: emits a structured success outcome event inside the family-call span carrying elapsed telemetry nanoseconds and emitted output form-descriptor spellings, and returns `Ok(output)`.
//!
//! Branches (`CipherProducerContractCheck::name`, `CipherConsumerContractCheck::name`, `std::fmt::Display`, and canonical `Ord` ordering across `CipherCallParams`, `CipherProducerContractCheck`, `CipherConsumerContractCheck`, `CipherProducerContractParams`, and `CipherConsumerContractParams`, `#[cfg(any(test, feature = "test-support"))]`):
//! - `BRANCH-CONTRACT-CHECK-SPELLING-AND-ORDER`: Condition: any closed variant of `CipherProducerContractCheck` or `CipherConsumerContractCheck` is queried via `name(self)`, formatted via `std::fmt::Display`, or compared via `PartialOrd`/`Ord` across `ALL` and `BTreeSet` insertion (alongside derived `Ord` comparisons on `CipherCallParams`, `CipherProducerContractParams`, and `CipherConsumerContractParams`).
//!   Decision: exhaustive `match` maps each check variant to its distinct canonical snake-case `&'static str` spelling (`Display::fmt` writing `self.name()`), and derived `Ord` orders every `ALL` slice strictly ascending so collecting reversed `ALL` into `BTreeSet` reproduces `ALL`.
//!   Dependency: `Ord::cmp` and `std::fmt::Formatter::write_str`.
//!   Outcome: returns the variant's distinct static `&'static str` spelling or `std::fmt::Result`, with `ALL` strictly ascending under `Ord`.
//!
//! Branches (`CipherProducerContractError::fmt`, `CipherProducerContractError::source`, `CipherConsumerContractError::fmt`, and `CipherConsumerContractError::source`, `#[cfg(any(test, feature = "test-support"))]`):
//! - `BRANCH-CONTRACT-ERROR-DISPLAY-AND-SOURCE`: Condition: any closed variant of `CipherProducerContractError` or `CipherConsumerContractError` is formatted via `std::fmt::Display` or queried via `std::error::Error::source`.
//!   Decision: exhaustive `match` formats check `name()` spellings, closed form descriptors, dispositions, refusal kinds, and secret-free `RelatedCipherCallSampleSpec` metadata with zero raw secret bytes, returning `Some(error)` on carried callee-error arms (`UnexpectedCallRefusal`, `OutputReceiptDecodeFailed`, `AcceptedSampleRefused`) and `None` on all direct contract-violation arms.
//!   Dependency: `CipherProducerContractCheck::name`, `CipherConsumerContractCheck::name`, `CipherDisposition::name` and `CipherRefusalKind::name` from [`crate::error`], and carried error `Display` implementations.
//!   Outcome: writes a secret-free diagnostic message returning `std::fmt::Result` or returns `Option<&(dyn std::error::Error + 'static)>`.
//!
//! Branches (`arb_related_cipher_call_sample_spec_for_plan`, `arb_related_cipher_call_sample_spec`, `arb_related_cipher_call_sample_for_plan`, `arb_related_cipher_call_sample`, and `build_related_cipher_call_sample*`, `#[cfg(any(test, feature = "test-support"))]`):
//! - `BRANCH-PROPTEST-RELATED-CALL-SAMPLE-BUILDERS`: Condition: caller requests a deterministic or seeded `proptest` related four-slot call sample spec or move-only `RelatedCipherCallSample` for a selected `CipherIdentifier` or explicit `(CipherIdentifier, CipherPlanParams)`.
//!   Decision: composes cross-slot consistent `DeploymentId`, `PieceGeometryProduct` across all accepted `PieceGeometryForm` variants, `CipherIvSlotInput` (`MultiUseDeployment` or `SingleUseAllocation` on `Encrypt`), `CipherKeySlotInput` (`MultiUseInMemory` or `SingleUseMoveOnly` wrapping memory-only `32`-byte `SecretMaterialKind::PieceGroupKey`), `CipherSliceProduct`, `CipherCounterWindow`, and `StageIdempotencyKey` covering `1`-byte and `1..=15`-byte keystream-truncated final slices, `16`-byte blocks, `16 KiB` classical and multi-piece post-quantum group boundaries, `u64::MAX` `SixtyFourIvSixtyFour` `2^68`-byte maximum-valid counters, and seeded interior ranges constructed exclusively through `try_new` and `encode`.
//!   Dependency: `CipherCounterWindow::resolve`, `CipherIvProduct::try_new`, `SingleUseCipherIvProduct::try_new`, and `CipherSliceProduct::try_new` from [`crate::declaration`], `SecretWrapper::try_new` from [`boundary_wrappers::secret_wrapper`], `StageIdempotencyKey::try_new` from [`boundary_wrappers::idempotency_primitives`], `DeploymentId::try_new` from [`protocol_products::deployment_identity`], `PieceGeometryProduct::encode` from [`protocol_products::piece_geometry`], `PieceGroupKeyProduct::try_new` and `SingleUsePieceGroupKeyProduct::try_new` from [`protocol_products::capsule_and_key_forms`], and `PayloadCipherIv::try_new` from [`protocol_products::compatibility_suite`].
//!   Outcome: returns `RelatedCipherCallSampleSpecStrategy`, `RelatedCipherCallSampleStrategy`, `RelatedCipherCallSampleSpec`, or `RelatedCipherCallSample` whose slots pass `accept_cipher_forms` and their owning receipt decoders.
//!
//! Branches (`run_cipher_producer_contract` and `run_cipher_consumer_contract`, `#[cfg(any(test, feature = "test-support"))]`):
//! - `BRANCH-PRODUCER-CONTRACT-RUNNER`: Condition: `run_cipher_producer_contract` replays `payload.regression_cases` and `FileFailurePersistence::SourceParallel("proptest-regressions")` fixtures ahead of boundary extremes and seeded `proptest` samples across all accepted `PieceGeometryForm` variants and all admitted `(CipherOperation, CipherIvCustodyMode, CipherKeyCustodyMode)` combinations for `params.identifier`.
//!   Decision: dispatches `deps.member` through `call_cipher`, verifies every emitted `CipherOutput` matches `accepted_forms.emitted_output_slice_form`, passes `CipherSliceProduct::decode_receipt` and `CipherSliceView::validate_against_window`, and preserves inherited `CounterLayout`, `DeploymentId`, `GroupIndex`, offsets, and exact byte length (`CR-01`).
//!   Verifies `committed_cipher_iv` (`decode_receipt` matching input `DeploymentId` and `PayloadCipherIv`) and `SingleUseCommitMode::OutputEmission` commit receipts iff single-use IV or key inputs were supplied, round-trips encrypt-then-decrypt to exact plaintext bytes, and matches aligned random-access interior sub-slices transformed from their block index alone without preceding stream bytes, shrinking and returning `Err(CipherProducerContractError)` on any violation.
//!   Dependency: `call_cipher`, `accept_cipher_forms` from [`crate::acceptance`], `CipherSliceProduct::decode_receipt`, `CipherSliceView::validate_against_window`, `CipherIvProduct::decode_receipt`, and `SingleUseCipherIvProduct::decode_receipt` from [`crate::declaration`], `SingleUseCommitReceipt` projections from [`boundary_wrappers::single_use_wrapper`], and `arb_related_cipher_call_sample*`.
//!   Outcome: returns `Ok(CipherProducerContractSuccessReturn { cases_verified })` when every check in `CipherProducerContractCheck::ALL` passes, or `Err(CipherProducerContractError)` carrying the failing `CipherProducerContractCheck` and minimized `Box<CipherContractRegressionCase>`.
//! - `BRANCH-CONSUMER-CONTRACT-RUNNER`: Condition: `run_cipher_consumer_contract` replays `payload.regression_cases` and `FileFailurePersistence::SourceParallel("proptest-regressions")` fixtures ahead of exact-bound, just-outside-bound, unaccepted-descriptor, cross-slot mismatch, `ResumeByKey`, unselected-identifier, and shrinking malformed-product cases across `call_cipher` and `ICipherPort::invoke`.
//!   Decision: verifies acceptance holds at every declared bound (`1`-byte and `1..=15`-byte final deployment slices, `16`-byte aligned group start and end blocks, `4 MiB` `MAX_CIPHER_SLICE_BYTES`, and `u64::MAX` `2^68`-byte maximum-valid block counter).
//!   Verifies refusal holds with `CipherDisposition::ValueRefusal` (`ReceiptFormRefusal`, `AlignmentRefusal`, `CounterOverflow`, `UnselectedIdentifier`, or `KeyPayloadMismatch`) on every unaccepted `NinetySixIvThirtyTwo` descriptor, operation or custody mismatch, cross-slot `DeploymentId` or `GroupIndex` mismatch, out-of-range `GroupIndex`, group-boundary straddle, non-terminal partial block, counter-window mismatch, checked `64`-bit counter overflow past `u64::MAX` / `2^68` bytes, and `arb_malformed_*` product encoding while asserting constant-time equality on every unconsumed `SingleUsePieceGroupKeyProduct` and `SingleUseCipherIvProduct` recovered via `CipherError::into_unconsumed_single_use_inputs`.
//!   Dependency: `call_cipher`, `ICipherPort::invoke` from [`crate::port`], `CipherError::into_unconsumed_single_use_inputs` from [`crate::error`], `arb_malformed_cipher_iv_product`, `arb_malformed_single_use_cipher_iv_product`, and `arb_malformed_cipher_slice_product` from [`crate::declaration`], `arb_malformed_piece_geometry_product` from [`protocol_products::piece_geometry`], `arb_malformed_piece_group_key_product` and `arb_malformed_single_use_piece_group_key_product` from [`protocol_products::capsule_and_key_forms`], and `arb_related_cipher_call_sample*`.
//!   Outcome: returns `Ok(CipherConsumerContractSuccessReturn { cases_verified })` when every check in `CipherConsumerContractCheck::ALL` passes, or `Err(CipherConsumerContractError)` carrying the failing `CipherConsumerContractCheck` and minimized `Box<CipherContractRegressionCase>`.

use std::fmt::{Debug, Formatter};

use crate::acceptance::{AcceptCipherFormsDeps, AcceptCipherFormsParams, accept_cipher_forms};
use crate::declaration::{CipherEffectPosture, CipherIdentifier};
use crate::error::{
    CipherError, CipherRecoveredSingleUseInputs, CipherValidErrorParams, CipherValueRefusalCause,
};
use crate::port::{CipherInvocationEnvelope, CipherPortParams};

use self::dispatch::{
    build_pre_decode_accept_payload, extract_unconsumed_single_use_from_envelope,
    map_composition_refusal_to_value_cause, record_call_outcome,
};

mod dispatch;
mod interface;
#[cfg(any(test, feature = "test-support"))]
mod interface_contract;
#[cfg(any(test, feature = "test-support"))]
mod mock;
#[cfg(any(test, feature = "test-support"))]
mod mock_consumer_bounds_cases;
#[cfg(any(test, feature = "test-support"))]
mod mock_consumer_cases;
#[cfg(any(test, feature = "test-support"))]
mod mock_consumer_contract;
#[cfg(any(test, feature = "test-support"))]
mod mock_consumer_unaccepted;
#[cfg(any(test, feature = "test-support"))]
mod mock_contract_types;
#[cfg(any(test, feature = "test-support"))]
mod mock_producer_contract;
#[cfg(any(test, feature = "test-support"))]
mod mock_producer_verifiers;
#[cfg(any(test, feature = "test-support"))]
mod mock_proptest;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_contract_runners;
#[cfg(test)]
mod test_dispatch_and_propagation;
#[cfg(test)]
mod test_pre_dispatch_forms;
#[cfg(test)]
mod test_reference_port;
#[cfg(test)]
mod test_runner_execution;
#[cfg(test)]
mod test_trace_capture;

pub use self::interface::{
    CipherCallDeps, CipherCallFn, CipherCallParams, CipherCallPayload, CipherCallReturn,
    CipherMemberMap, CipherPortHandle,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::interface::{
    CipherConsumerContractCheck, CipherConsumerContractDeps, CipherConsumerContractError,
    CipherConsumerContractFn, CipherConsumerContractParams, CipherConsumerContractPayload,
    CipherConsumerContractReturn, CipherConsumerContractSuccessReturn,
    CipherContractRegressionCase, CipherProducerContractCheck, CipherProducerContractDeps,
    CipherProducerContractError, CipherProducerContractFn, CipherProducerContractParams,
    CipherProducerContractPayload, CipherProducerContractReturn,
    CipherProducerContractSuccessReturn, RelatedCipherCallSample, RelatedCipherCallSampleSpec,
    RelatedCipherCallSampleSpecStrategy, RelatedCipherCallSampleStrategy,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock::{
    CipherCallDepsOverrides, CipherCallParamsOverrides, CipherConsumerContractDepsOverrides,
    CipherConsumerContractParamsOverrides, CipherConsumerContractPayloadOverrides,
    CipherConsumerContractSuccessReturnOverrides, CipherContractRegressionCaseOverrides,
    CipherProducerContractDepsOverrides, CipherProducerContractParamsOverrides,
    CipherProducerContractPayloadOverrides, CipherProducerContractSuccessReturnOverrides,
    RelatedCipherCallSampleOverrides, RelatedCipherCallSampleSpecOverrides,
    arb_related_cipher_call_sample, arb_related_cipher_call_sample_for_plan,
    arb_related_cipher_call_sample_spec, arb_related_cipher_call_sample_spec_for_plan,
    build_cipher_call_deps, build_cipher_call_params, build_cipher_consumer_contract_deps,
    build_cipher_consumer_contract_params, build_cipher_consumer_contract_payload,
    build_cipher_consumer_contract_success_return, build_cipher_contract_regression_case,
    build_cipher_producer_contract_deps, build_cipher_producer_contract_params,
    build_cipher_producer_contract_payload, build_cipher_producer_contract_success_return,
    build_related_cipher_call_sample, build_related_cipher_call_sample_spec, mock_call_cipher,
    mock_run_cipher_consumer_contract, mock_run_cipher_producer_contract,
    run_cipher_consumer_contract, run_cipher_producer_contract,
};

impl Debug for CipherCallDeps {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        let member_names: Vec<&'static str> = self
            .members
            .keys()
            .copied()
            .map(CipherIdentifier::name)
            .collect();
        f.debug_struct("CipherCallDeps")
            .field("members", &member_names)
            .finish()
    }
}

/// Single `cipher-port` family call entrypoint dispatching constructed [`crate::port::ICipherPort`] members keyed by [`CipherIdentifier`] (`CR-01`).
///
/// # Examples
///
/// ```
/// // Covers: CR-01, BRANCH-CALL-DISPATCH-SUCCESS, BRANCH-CALL-RESUME-BY-KEY-REFUSED, BRANCH-CALL-RECEIPT-FORM-REFUSED
/// // Contract: call_cipher dispatches registered ICipherPort members on accepted Fresh payloads, refuses ResumeByKey fail-closed for pure in-process members, and refuses mismatched slot descriptors pre-dispatch while recovering unconsumed single-use inputs by move.
/// // Arrange: test ICipherPort registered under Aes256Ctr in CipherCallDeps, a SingleUseAllocation Encrypt payload, a ResumeByKey payload, and a Decrypt payload erroneously supplying SingleUseAllocation IV.
/// // Act: invoke call_cipher on the valid Encrypt payload, on ResumeByKey, and on the mismatched Decrypt payload.
/// // Assert: Encrypt returns Ok(CipherOutput) with committed_cipher_iv and OutputEmission receipt, ResumeByKey returns ValueRefusal(KeyPayloadMismatch), and mismatched Decrypt returns ValueRefusal(OperationIvCustodyDisallowed) recovering the unconsumed SingleUseCipherIvProduct by move.
/// use std::sync::Arc;
/// use boundary_wrappers::idempotency_primitives::{
///     CORRELATION_ID_BYTE_LENGTH, IdempotencyScopeKind, STAGE_IDENTITY_DIGEST_BYTE_LENGTH,
///     StageIdempotencyKey, StageIdempotencyKeyConstructorParams,
/// };
/// use boundary_wrappers::secret_wrapper::{
///     SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParams,
/// };
/// use boundary_wrappers::single_use_wrapper::{SingleUseCommitMode, SingleUseCommitParams};
/// use cipher_port::call::{CipherCallDeps, CipherCallParams, CipherMemberMap, call_cipher};
/// use cipher_port::declaration::{
///     CipherIdentifier, CipherInputSlot, CipherIvCustodyMode, CipherIvFormDescriptor,
///     CipherIvReceiptParams, CipherIvView, CipherKeyCustodyMode, CipherOperation,
///     CipherPlanParams, CipherSliceFormDescriptor, CipherSlicePayloadKind, CipherSliceProduct,
///     CipherSliceProductConstructorParams, CipherSliceReceiptParams, CipherSliceView,
///     SingleUseCipherIvProduct, SingleUseCipherIvProductConstructorParams,
/// };
/// use cipher_port::error::{
///     CipherError, CipherReceiptRefusalReason, CipherRecoveredSingleUseInputs,
///     CipherValidErrorParams, CipherValueRefusalCause,
/// };
/// use cipher_port::port::{
///     CipherInput, CipherInvocationEnvelope, CipherIvSlotInput, CipherKeySlotInput,
///     CipherOutput, CipherPortParams, CipherPortPayload, CipherPortReturn, ICipherPort,
/// };
/// use protocol_products::capsule_and_key_forms::{
///     AES_256_PIECE_GROUP_KEY_BYTES, PieceGroupKeyFormDescriptor, PieceGroupKeyProduct,
///     PieceGroupKeyProductConstructorParams, PieceGroupKeyView,
/// };
/// use protocol_products::compatibility_suite::{PayloadCipherIv, PayloadCipherIvConstructorParams};
/// use protocol_products::deployment_identity::{
///     BYTES64_IDENTIFIER_BYTES, DeploymentId, DeploymentIdConstructorParams,
///     DeploymentIdFormDescriptor, DeploymentIdView,
/// };
/// use protocol_products::piece_geometry::{
///     AddressableExtent, AddressableExtentConstructorParams, CounterLayout,
///     EncodePieceGeometryParams, ExtentWireWidth, GroupIndex, GroupIndexConstructorParams,
///     MIN_PIECE_SIZE_BYTES, PieceGeometry, PieceGeometryConstructorParams, PieceGeometryForm,
///     PieceGeometryProduct, PieceGeometryView, PieceGroupSize, PieceGroupSizeConstructorParams,
///     PieceSize, PieceSizeConstructorParams,
/// };
///
/// struct XorEchoPort;
///
/// impl ICipherPort for XorEchoPort {
///     fn invoke(&self, params: CipherPortParams, payload: CipherPortPayload) -> CipherPortReturn {
///         let CipherInvocationEnvelope::Fresh(boxed) = payload.envelope else {
///             return Err(CipherError::from_valid(CipherValidErrorParams::ValueRefusal {
///                 cause: CipherValueRefusalCause::KeyPayloadMismatch,
///                 unconsumed_inputs: CipherRecoveredSingleUseInputs {
///                     piece_group_key: None,
///                     initialization_vector: None,
///                 },
///             }));
///         };
///         let input = *boxed;
///         let slice_view = input
///             .input_slice
///             .decode_receipt(CipherSliceReceiptParams {
///                 accepted_form: params.plan_params.expected_input_slice_form(),
///             })
///             .expect("valid slice");
///         let out_form = params.plan_params.emitted_output_slice_form();
///         let output_slice = CipherSliceProduct::try_new(CipherSliceProductConstructorParams {
///             form_descriptor: out_form,
///             view: CipherSliceView {
///                 payload_kind: out_form.payload_kind(),
///                 slice_bytes: slice_view.slice_bytes.into_iter().map(|b| b ^ 0x5A).collect(),
///                 ..slice_view
///             },
///         })
///         .expect("valid output slice");
///         let (committed_cipher_iv, initialization_vector_commit_receipt) =
///             match input.initialization_vector {
///                 CipherIvSlotInput::MultiUseDeployment(_) => (None, None),
///                 CipherIvSlotInput::SingleUseAllocation(su_iv) => {
///                     let out = su_iv
///                         .commit(SingleUseCommitParams { mode: SingleUseCommitMode::OutputEmission })
///                         .expect("single-use IV commits");
///                     (Some(out.cipher_iv), Some(out.commit_receipt))
///                 }
///             };
///         Ok(CipherOutput {
///             output_slice,
///             committed_cipher_iv,
///             piece_group_key_commit_receipt: None,
///             initialization_vector_commit_receipt,
///         })
///     }
/// }
///
/// // Arrange
/// let mut members = CipherMemberMap::new();
/// members.insert(CipherIdentifier::Aes256Ctr, Arc::new(XorEchoPort));
/// let deps = CipherCallDeps { members };
/// let deployment_id = DeploymentId::try_new(DeploymentIdConstructorParams {
///     form_descriptor: DeploymentIdFormDescriptor::CanonicalBytes64,
///     view: DeploymentIdView { bytes: [0x22_u8; BYTES64_IDENTIFIER_BYTES] },
/// })?;
/// let geometry = PieceGeometry::try_new(PieceGeometryConstructorParams {
///     piece_size: PieceSize::try_new(PieceSizeConstructorParams { bytes: MIN_PIECE_SIZE_BYTES })?,
///     piece_group_size: PieceGroupSize::try_new(PieceGroupSizeConstructorParams {
///         bytes: MIN_PIECE_SIZE_BYTES,
///     })?,
///     addressable_extent: AddressableExtent::try_new(AddressableExtentConstructorParams {
///         counter_layout: CounterLayout::SixtyFourIvSixtyFour,
///         total_bytes: u128::from(MIN_PIECE_SIZE_BYTES),
///     })?,
/// })?;
/// let geometry_product = PieceGeometryProduct::encode(EncodePieceGeometryParams {
///     form: PieceGeometryForm::FieldFrame {
///         counter_layout: CounterLayout::SixtyFourIvSixtyFour,
///         extent_width: ExtentWireWidth::SixtyFour,
///     },
///     view: PieceGeometryView { geometry },
/// })?;
/// let iv_view = CipherIvView {
///     deployment_id: deployment_id.clone(),
///     initialization_vector: PayloadCipherIv::try_new(PayloadCipherIvConstructorParams {
///         counter_layout: CounterLayout::SixtyFourIvSixtyFour,
///         bytes: b"DOC_IV64",
///     })?,
/// };
/// let group_zero = GroupIndex::try_new(GroupIndexConstructorParams { index: 0 })?;
/// let key_product = PieceGroupKeyProduct::try_new(PieceGroupKeyProductConstructorParams {
///     form_descriptor: PieceGroupKeyFormDescriptor::SixtyFourIvSixtyFour,
///     view: PieceGroupKeyView {
///         deployment_id: deployment_id.clone(),
///         group_index: group_zero,
///         counter_layout: CounterLayout::SixtyFourIvSixtyFour,
///         key_material: SecretWrapper::try_new(SecretWrapperConstructorParams {
///             form_descriptor: SecretFormDescriptor::PieceGroupKey {
///                 declared_byte_length: AES_256_PIECE_GROUP_KEY_BYTES,
///             },
///             secret_bytes: vec![0x99_u8; AES_256_PIECE_GROUP_KEY_BYTES],
///         })?,
///     },
/// })?;
/// let plaintext_slice = CipherSliceProduct::try_new(CipherSliceProductConstructorParams {
///     form_descriptor: CipherSliceFormDescriptor::PlaintextSixtyFourIvSixtyFour,
///     view: CipherSliceView {
///         payload_kind: CipherSlicePayloadKind::Plaintext,
///         counter_layout: CounterLayout::SixtyFourIvSixtyFour,
///         deployment_id,
///         group_index: group_zero,
///         group_byte_offset: 0,
///         starting_block_index: 0,
///         is_final_deployment_slice: false,
///         slice_bytes: vec![0x11_u8; 16],
///     },
/// })?;
/// let idempotency_key = StageIdempotencyKey::try_new(StageIdempotencyKeyConstructorParams {
///     scope_kind: IdempotencyScopeKind::StageExecution,
///     correlation_id: [0x33_u8; CORRELATION_ID_BYTE_LENGTH],
///     stage_identity_digest: [0x44_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH],
///     issued_at_unix_millis: 1_700_000_000_000,
/// })?;
///
/// // Act
/// let encrypted = call_cipher(
///     &deps,
///     CipherCallParams {
///         identifier: CipherIdentifier::Aes256Ctr,
///         plan_params: CipherPlanParams {
///             operation: CipherOperation::Encrypt,
///             counter_layout: CounterLayout::SixtyFourIvSixtyFour,
///             iv_custody_mode: CipherIvCustodyMode::SingleUseAllocation,
///             key_custody_mode: CipherKeyCustodyMode::MultiUseInMemory,
///         },
///     },
///     CipherPortPayload {
///         idempotency_key,
///         envelope: CipherInvocationEnvelope::Fresh(Box::new(CipherInput {
///             piece_geometry: geometry_product.clone(),
///             initialization_vector: CipherIvSlotInput::SingleUseAllocation(
///                 SingleUseCipherIvProduct::try_new(SingleUseCipherIvProductConstructorParams {
///                     form_descriptor: CipherIvFormDescriptor::SixtyFourBit,
///                     view: iv_view.clone(),
///                 })?,
///             ),
///             piece_group_key: CipherKeySlotInput::MultiUseInMemory(key_product.clone()),
///             input_slice: plaintext_slice,
///         })),
///     },
/// )?;
/// let resume_err = call_cipher(
///     &deps,
///     CipherCallParams {
///         identifier: CipherIdentifier::Aes256Ctr,
///         plan_params: CipherPlanParams {
///             operation: CipherOperation::Decrypt,
///             counter_layout: CounterLayout::SixtyFourIvSixtyFour,
///             iv_custody_mode: CipherIvCustodyMode::MultiUseDeployment,
///             key_custody_mode: CipherKeyCustodyMode::MultiUseInMemory,
///         },
///     },
///     CipherPortPayload {
///         idempotency_key,
///         envelope: CipherInvocationEnvelope::ResumeByKey,
///     },
/// )
/// .expect_err("ResumeByKey must be refused");
/// let decrypt_su_iv_err = call_cipher(
///     &deps,
///     CipherCallParams {
///         identifier: CipherIdentifier::Aes256Ctr,
///         plan_params: CipherPlanParams {
///             operation: CipherOperation::Decrypt,
///             counter_layout: CounterLayout::SixtyFourIvSixtyFour,
///             iv_custody_mode: CipherIvCustodyMode::MultiUseDeployment,
///             key_custody_mode: CipherKeyCustodyMode::MultiUseInMemory,
///         },
///     },
///     CipherPortPayload {
///         idempotency_key,
///         envelope: CipherInvocationEnvelope::Fresh(Box::new(CipherInput {
///             piece_geometry: geometry_product,
///             initialization_vector: CipherIvSlotInput::SingleUseAllocation(
///                 SingleUseCipherIvProduct::try_new(SingleUseCipherIvProductConstructorParams {
///                     form_descriptor: CipherIvFormDescriptor::SixtyFourBit,
///                     view: iv_view.clone(),
///                 })?,
///             ),
///             piece_group_key: CipherKeySlotInput::MultiUseInMemory(key_product),
///             input_slice: encrypted.output_slice.clone(),
///         })),
///     },
/// )
/// .expect_err("Decrypt must refuse SingleUseAllocation IV pre-dispatch");
///
/// // Assert
/// assert!(encrypted.committed_cipher_iv.is_some());
/// assert_eq!(
///     encrypted
///         .initialization_vector_commit_receipt
///         .map(|receipt| receipt.commit_mode),
///     Some(SingleUseCommitMode::OutputEmission)
/// );
/// assert_eq!(
///     resume_err,
///     CipherError::from_valid(CipherValidErrorParams::ValueRefusal {
///         cause: CipherValueRefusalCause::KeyPayloadMismatch,
///         unconsumed_inputs: CipherRecoveredSingleUseInputs {
///             piece_group_key: None,
///             initialization_vector: None,
///         },
///     })
/// );
/// assert_eq!(
///     decrypt_su_iv_err,
///     CipherError::from_valid(CipherValidErrorParams::ValueRefusal {
///         cause: CipherValueRefusalCause::ReceiptFormRefusal {
///             slot: CipherInputSlot::InitializationVector,
///             reason: CipherReceiptRefusalReason::OperationIvCustodyDisallowed {
///                 operation: CipherOperation::Decrypt,
///                 received_mode: CipherIvCustodyMode::SingleUseAllocation,
///             },
///         },
///         unconsumed_inputs: CipherRecoveredSingleUseInputs {
///             piece_group_key: None,
///             initialization_vector: Some(SingleUseCipherIvProduct::try_new(
///                 SingleUseCipherIvProductConstructorParams {
///                     form_descriptor: CipherIvFormDescriptor::SixtyFourBit,
///                     view: iv_view.clone(),
///                 },
///             )?),
///         },
///     })
/// );
/// let recovered_iv = decrypt_su_iv_err
///     .into_unconsumed_single_use_inputs()
///     .initialization_vector
///     .ok_or("missing recovered single-use IV")?;
/// assert_eq!(
///     recovered_iv.decode_receipt(CipherIvReceiptParams {
///         accepted_form: CipherIvFormDescriptor::SixtyFourBit,
///     })?,
///     iv_view
/// );
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub fn call_cipher(
    deps: &CipherCallDeps,
    params: CipherCallParams,
    payload: CipherCallPayload,
) -> CipherCallReturn {
    let span = tracing::info_span!(
        "cipher_port.call_cipher",
        correlation_id = ?payload.idempotency_key.correlation_id(),
        stage_scope = payload.idempotency_key.scope_kind().name(),
        stage_identity_digest = ?payload.idempotency_key.stage_identity_digest(),
        member = params.identifier.name(),
        operation = params.plan_params.operation.name(),
    );
    let _entered = span.enter();

    #[cfg(not(target_arch = "wasm32"))]
    let started_at = std::time::Instant::now();

    let outcome = execute_call_cipher(deps, params, payload);

    #[cfg(not(target_arch = "wasm32"))]
    let elapsed_nanos: u128 = started_at.elapsed().as_nanos();
    #[cfg(target_arch = "wasm32")]
    let elapsed_nanos: u128 = 0_u128;

    record_call_outcome(elapsed_nanos, &outcome);
    outcome
}

fn execute_call_cipher(
    deps: &CipherCallDeps,
    params: CipherCallParams,
    payload: CipherCallPayload,
) -> CipherCallReturn {
    let Some(member) = deps.members.get(&params.identifier) else {
        let unconsumed_inputs = extract_unconsumed_single_use_from_envelope(payload.envelope);
        return Err(CipherError::from_valid(
            CipherValidErrorParams::ValueRefusal {
                cause: CipherValueRefusalCause::UnselectedIdentifier {
                    identifier: params.identifier,
                },
                unconsumed_inputs,
            },
        ));
    };

    let declaration = params.identifier.declaration();
    match &payload.envelope {
        CipherInvocationEnvelope::ResumeByKey => match declaration.effect_posture() {
            CipherEffectPosture::PureInProcessTransform => {
                if !declaration.effect_posture().performs_irreversible_effect() {
                    return Err(CipherError::from_valid(
                        CipherValidErrorParams::ValueRefusal {
                            cause: CipherValueRefusalCause::KeyPayloadMismatch,
                            unconsumed_inputs: CipherRecoveredSingleUseInputs {
                                piece_group_key: None,
                                initialization_vector: None,
                            },
                        },
                    ));
                }
            }
        },
        CipherInvocationEnvelope::Fresh(input) => {
            let accept_payload = build_pre_decode_accept_payload(input);
            if let Err(refusal) = accept_cipher_forms(
                &AcceptCipherFormsDeps::default(),
                AcceptCipherFormsParams {
                    declaration,
                    plan_params: params.plan_params,
                    suite_expectations: None,
                },
                accept_payload,
            ) {
                let cause = map_composition_refusal_to_value_cause(
                    params.plan_params,
                    &accept_payload,
                    refusal,
                );
                let unconsumed_inputs =
                    extract_unconsumed_single_use_from_envelope(payload.envelope);
                return Err(CipherError::from_valid(
                    CipherValidErrorParams::ValueRefusal {
                        cause,
                        unconsumed_inputs,
                    },
                ));
            }
        }
    }

    member.invoke(
        CipherPortParams {
            plan_params: params.plan_params,
        },
        payload,
    )
}
