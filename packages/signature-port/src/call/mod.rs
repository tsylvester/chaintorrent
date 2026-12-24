//! Single protocol, account, attestation, and voucher signature family call entrypoint and `test-support` reusable producer and consumer contract runners over [`crate::declaration`], [`crate::error`], [`crate::port`], [`crate::acceptance`], [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`boundary_wrappers::idempotency_primitives`], [`protocol_products::deployment_identity`], [`protocol_products::key_commitment`], and [`protocol_products::intent_and_voucher_forms`].
//!
//! This entry folder sits at the top of `signature-port` with zero concrete, algebraic-capability, process-boundary, or vendor cryptographic dependencies, owning the sole family dispatch entrypoint `call_signature` consumed by `plan-orchestrator`, composition roots, and outer concretes making declared inner signature calls across all eight `SignatureIdentifier` members (`ml_dsa_87`, `ml_dsa_65`, `composite_mldsa87_p384`, `composite_mldsa65_p384`, `ed25519`, `secp256k1`, `p256`, `p384`), together with the `#[cfg(any(test, feature = "test-support"))]` reusable producer and consumer contract test runners executed by every `concrete-signature-*` test target.
//! Callers never receive a concrete or adapter handle: `SignatureCallDeps` holds constructed `&dyn ISignaturePort` collaborators from [`crate::port`] in a deterministic `BTreeMap` keyed by `SignatureIdentifier` from [`crate::declaration`] (forbidding `HashMap` and `HashSet`), keeping address derivation outside `signature-port` (`PrincipalId` width belongs to `chain-forms-port` over [`protocol_products::deployment_identity`]) and excluding subset-only public-key recovery across all eight `u16` `SignatureSchemeId` schemes from [`protocol_products::key_commitment`] (`CR-03@v3`).
//! Across every invocation, `signature-port` grants zero post-quantum anchor rotation or cross-chain migration authority to `SignatureSchemeId::Secp256k1` (`X33`), isolates `RFC 10073` `.49`/`.46` `P-384` composite component keys (`S40`) and `LC08` `EcdsaP256`/`EcdsaP384` upstream ingest attestations, and emits signature-byte-free `SignatureVerificationProduct` receipts keyed strictly on explicit nonces (`IntentNonce`, `VoucherNonce`, and `ReplayKeyingModeIdentifier` from [`protocol_products::intent_and_voucher_forms`] and [`protocol_products::key_commitment`], `X33`).
//! Because every `signature-port` member is an in-process concrete (`SignatureEffectProfile::PureInProcessTransform` in [`crate::declaration`]) with zero durable idempotency-store custody, `signature-port` exports zero `port_substitute` and `SignatureCallPayload` carries fresh `SignatureCallInput` (`Sign` or `Verify`) paired with narrowed `ExecutionStageIdempotencyKey` from [`boundary_wrappers::idempotency_primitives`] (excluding whole-pipeline `IdempotencyScopeKind::SagaRun` at compile time while widening infallibly via `into_stage_idempotency_key` into `ISignaturePort` payloads and `SignatureError` stage attribution) with no key-only resume arm.
//! Secret signing-key material stays wrapped inside zeroize-on-drop `SecretWrapper` from [`boundary_wrappers::secret_wrapper`] or move-only `SingleUseWrapper` from [`boundary_wrappers::single_use_wrapper`] across pre-dispatch form validation, port delegation, and pre-effect move recovery inside `SignatureError` from [`crate::error`].
//! Every `call_signature` invocation executes inside a direct `tracing::info_span!("signature_call", ...)` attached via `tracing::Instrument::instrument` (holding zero non-`Send` span guards or lock guards across `.await`) carrying hex-formatted `run_key` (`correlation_id`), `stage_id` (`stage_identity_digest`), `execution_scope` (`ExecutionIdempotencyScopeKind::name`), `member_identifier` (`SignatureIdentifier::name`), and `operation` (`SignatureOperationKind::name`), and emits one structured outcome event (`tracing::info!` on `Ok`, `tracing::warn!` on `Err`) carrying `duration_micros: u128` alongside identifier `.name()` spellings and form-descriptor summaries alone.
//! Monotonic elapsed microseconds are recorded via `std::time::Instant` under `#[cfg(not(target_arch = "wasm32"))]` and as `0_u128` under `#[cfg(target_arch = "wasm32")]` strictly for that `tracing` outcome event without entering any return product, error, or branch decision, keeping `signature-port` deterministic, WASM-compatible, and independent of `clock-port`.
//! `#[cfg(test)]` unit tests capture and assert all required `"signature_call"` spans and structured `tracing::info!` / `tracing::warn!` outcome events exclusively through `telemetry_capture::capture::arm` (`telemetry-capture` in `[dev-dependencies]` with `features = ["test-support"]`), arming with caller target filter `targets: vec!["signature_port::call".to_owned()]` and a bounded `max_records` limit, disarming via `CaptureGuard::finish` before any subsequent `arm` on the same thread, asserting directly on `CapturedTelemetry` (`spans` and `events`), and holding zero local `tracing::Subscriber`, zero `set_global_default` / `set_default` / `with_default` / `rebuild_interest_cache` calls, zero local capture-harness wrapper, and zero retries, warm-up calls, yields, sleeps, or locks (`CR-03@v3`).
#![cfg_attr(
    test,
    doc = "",
    doc = " Also cross-references [`telemetry_capture::capture`] for `#[cfg(test)]` telemetry assertions via `telemetry-capture` (`[dev-dependencies]`, `features = [\"test-support\"]`)."
)]
//!
//! Requirements:
//! - `CR-03@v3`
//!
//! Architectural surface and owned types (with zero shared prefix or suffix across every closed enum's variants and zero production `Default` implementations):
//! - Production family-call dependency, parameter, input, payload, output, future, and entrypoint definitions:
//!   - `SignatureCallDeps` (`Clone`, custom secret-free `std::fmt::Debug` formatting only sorted registered `SignatureIdentifier` keys via `BTreeMap::keys`, `Send + Sync + 'static`; `pub members: std::collections::BTreeMap<SignatureIdentifier, std::sync::Arc<dyn ISignaturePort>>` over [`crate::declaration`] and [`crate::port`]), holding only constructed `&dyn ISignaturePort` collaborator handles keyed by `SignatureIdentifier` with zero concrete, vendor, or unused handles.
//!   - `SignatureCallParams` (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; `pub identifier: SignatureIdentifier`, `pub plan_params: SignatureStagePlanParams` from [`crate::declaration`]), pairing the selected member identifier with the admitted stage operation, `SignatureLayerRole`, `SignatureContextPolicy`, `declared_context_bounds`, `required_replay_mode`, and `S40` `disallowed_component_commitments`.
//!   - `SignatureCallInput` (move-only `!Clone`, `!Copy`, `Send + Sync + 'static`, form-descriptor-only `std::fmt::Debug` delegating to `SignatureSignInput` and `SignatureVerifyInput` with zero raw secret bytes; closed variants `Sign(SignatureSignInput)` and `Verify(SignatureVerifyInput)` over [`crate::port`]):
//!     Exposes `pub const fn operation(&self) -> SignatureOperationKind`, `pub fn input_forms(&self) -> SignatureInputForms` (projecting `Sign` into `SignatureSignInputForms` with `SignatureSigningCustodyForm::Persistent` over `SecretFormDescriptor` from [`boundary_wrappers::secret_wrapper`] or `SignatureSigningCustodyForm::SingleUse` over `SingleUseFormDescriptor` from [`boundary_wrappers::single_use_wrapper`], and `Verify` into `SignatureVerifyInputForms` from [`crate::acceptance`] without decoding wire bytes or consuming `SingleUseSigningMaterial`), and `pub fn into_unconsumed_signing_material(self) -> Option<SingleUseSigningMaterial>`.
//!   - `SignatureCallPayload` (move-only `!Clone`, `!Copy`, `Send + Sync + 'static`, form-descriptor-only `std::fmt::Debug` rendering zero raw secret bytes; `pub idempotency_key: ExecutionStageIdempotencyKey` from [`boundary_wrappers::idempotency_primitives`], `pub input: SignatureCallInput`).
//!   - `SignatureCallOutput` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Hash`; closed variants `DigitalSignature(DigitalSignatureProduct)` and `VerificationReceipt(SignatureVerificationProduct)` over [`crate::declaration`]):
//!     Exposes `pub const fn operation(&self) -> SignatureOperationKind`, `pub fn emitted_form(&self) -> SignatureEmittedOutputForm` over [`crate::acceptance`], and `pub fn scheme_id(&self) -> SignatureSchemeId` over [`protocol_products::key_commitment`].
//!   - Direct two-arm return alias `SignatureCallReturn = Result<SignatureCallOutput, SignatureError>` (returning `SignatureCallOutput` or `SignatureError` from [`crate::error`] directly with zero per-function `<Fn>SuccessReturn` or `<Fn>ErrorReturn` wrappers), sendable heap-allocated future alias `SignatureCallFuture<'a> = std::pin::Pin<Box<dyn std::future::Future<Output = SignatureCallReturn> + Send + 'a>>`, function-pointer alias `CallSignatureFn = for<'a> fn(&'a SignatureCallDeps, SignatureCallParams, SignatureCallPayload) -> SignatureCallFuture<'a>`, and primary family call entrypoint `pub fn call_signature<'a>(deps: &'a SignatureCallDeps, params: SignatureCallParams, payload: SignatureCallPayload) -> SignatureCallFuture<'a>`.
//! - Behind `#[cfg(any(test, feature = "test-support"))]` (exporting zero `ISignaturePort` `port_substitute`):
//!   - Production owned-object builders and standalone function mock:
//!     - `SignatureCallDepsOverrides` (`#[derive(Default)]`; `pub members: Option<std::collections::BTreeMap<SignatureIdentifier, std::sync::Arc<dyn ISignaturePort>>>`) and `build_signature_call_deps(overrides: SignatureCallDepsOverrides) -> SignatureCallDeps`, defaulting `members` to an empty `BTreeMap`.
//!     - `SignatureCallParamsOverrides` (`#[derive(Default)]`; `pub identifier: Option<SignatureIdentifier>`, `pub plan_params: Option<SignatureStagePlanParams>`) and `build_signature_call_params(overrides: SignatureCallParamsOverrides) -> SignatureCallParams`, defaulting `identifier` to `SignatureIdentifier::MlDsa87` and `plan_params` via `build_signature_stage_plan_params` from [`crate::declaration`] with `operation: Some(SignatureOperationKind::Sign)`.
//!     - `SignatureCallPayloadOverrides` (`#[derive(Default)]`; `pub idempotency_key: Option<ExecutionStageIdempotencyKey>`, `pub input: Option<SignatureCallInput>`) and `build_signature_call_payload(overrides: SignatureCallPayloadOverrides) -> SignatureCallPayload`, defaulting `idempotency_key` via `build_execution_stage_idempotency_key` from [`boundary_wrappers::idempotency_primitives`] and `input` to `SignatureCallInput::Sign(build_signature_sign_input(Default::default()))` from [`crate::port`].
//!     - `mock_call_signature` implementing `CallSignatureFn` with zero extra parameters, returning a ready `Send` future resolving to `Ok(SignatureCallOutput::DigitalSignature(build_digital_signature_product(Default::default())))` on `SignatureOperationKind::Sign` and `Ok(SignatureCallOutput::VerificationReceipt(build_signature_verification_product(Default::default())))` on `SignatureOperationKind::Verify`.
//!   - Reusable producer and consumer contract-runner types, builders, runners, and function mocks:
//!     - Bounded per-form `proptest` sample-count constants `DEFAULT_SIGNATURE_CONTRACT_PROPTEST_CASES` (`16_u32`) and `MAX_SIGNATURE_CONTRACT_PROPTEST_CASES` (`1_024_u32`).
//!     - Closed check-phase identifier `SignatureContractCheckKind` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; variants `ProducerSignOutputConformance`, `ProducerVerifyReceiptConformance`, `ConsumerAcceptedFormsAndBounds`, `ConsumerUnacceptedFormDescriptors`, `ConsumerOutsideDeclaredBounds`, `ConsumerMalformedEncodingsAndInvalidValues`, with `ALL: [Self; 6]` in strictly ascending `Ord` order and `const fn name(self) -> &'static str` returning lowercase snake-case spellings).
//!     - Cryptographic keypair fixture `SignatureContractKeypairFixture` (`Clone`, form-descriptor-only `std::fmt::Debug` rendering zero raw secret bytes, `PartialEq`, `Eq`; `pub signing_key_params: SigningKeyConstructorParams`, `pub verifying_key: VerifyingKeyProduct` over [`crate::declaration`], minting both persistent `SigningKeyProduct` and fresh per-sample move-only `SingleUseSigningMaterial`) with `SignatureContractKeypairFixtureOverrides` and `build_signature_contract_keypair_fixture`.
//!     - Narrowed persisted producer and consumer regression sample, case, and shrunk-violation sum definitions (making cross-runner and mismatched `(check_kind, sample)` combinations unrepresentable):
//!       - `SignatureProducerRegressionSample` (`Clone`, `Debug`, `PartialEq`, `Eq`; closed variants `Sign { signing_key_form: SigningKeyFormDescriptor, use_single_use_custody: bool, message: SignatureMessageProduct }` and `Verify { signing_key_form: SigningKeyFormDescriptor, message: SignatureMessageProduct }`, exposing `pub const fn check_kind(&self) -> SignatureContractCheckKind` mapping `Sign` to `ProducerSignOutputConformance` and `Verify` to `ProducerVerifyReceiptConformance`), paired with `SignatureProducerRegressionCase` (`Clone`, `Debug`, `PartialEq`, `Eq`; `pub plan_params: SignatureStagePlanParams`, `pub sample: SignatureProducerRegressionSample`), `SignatureProducerRegressionCaseOverrides`, and `build_signature_producer_regression_case`.
//!       - `SignatureConsumerRegressionSample` (`Clone`, `Debug`, `PartialEq`, `Eq`, exposing `pub const fn check_kind(&self) -> SignatureContractCheckKind`):
//!         - Accepted and outside-bounds replay variants: `AcceptedSign { signing_key_form: SigningKeyFormDescriptor, use_single_use_custody: bool, message: SignatureMessageProduct }` and `AcceptedVerify { signing_key_form: SigningKeyFormDescriptor, message: SignatureMessageProduct }` (mapping to `ConsumerAcceptedFormsAndBounds`), plus `OutsideBoundsSign { signing_key_form: SigningKeyFormDescriptor, use_single_use_custody: bool, message: SignatureMessageProduct }` and `OutsideBoundsVerify { signing_key_form: SigningKeyFormDescriptor, message: SignatureMessageProduct }` (mapping to `ConsumerOutsideDeclaredBounds`).
//!         - Malformed and tampered replay variants (mapping to `ConsumerMalformedEncodingsAndInvalidValues`): `MalformedSigningKey { product: SigningKeyProduct, message: SignatureMessageProduct }`, `MalformedVerifyingKey { product: VerifyingKeyProduct, message: SignatureMessageProduct, signature: DigitalSignatureProduct }`, `MalformedMessageOnSign { signing_key_form: SigningKeyFormDescriptor, use_single_use_custody: bool, message: SignatureMessageProduct }`, `MalformedMessageOnVerify { signing_key_form: SigningKeyFormDescriptor, message: SignatureMessageProduct, signature: DigitalSignatureProduct }`, and `MalformedOrInvalidSignature { signing_key_form: SigningKeyFormDescriptor, message: SignatureMessageProduct, signature: DigitalSignatureProduct }`.
//!         - Paired with `SignatureConsumerRegressionCase` (`Clone`, `Debug`, `PartialEq`, `Eq`; `pub plan_params: SignatureStagePlanParams`, `pub sample: SignatureConsumerRegressionSample`), `SignatureConsumerRegressionCaseOverrides`, and `build_signature_consumer_regression_case`, plus closed shrunk-violation sum `SignatureContractRegressionCase` (`Clone`, `Debug`, `PartialEq`, `Eq`; `Producer(SignatureProducerRegressionCase)`, `Consumer(SignatureConsumerRegressionCase)`, exposing `pub const fn check_kind(&self) -> SignatureContractCheckKind`).
//!     - Shared runner parameters `SignatureContractRunnerParams` (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; `pub declaration: SignatureMemberDeclaration`, `pub proptest_cases_per_form: u32`, `pub deterministic_seed: [u8; 32]`) with `SignatureContractRunnerParamsOverrides` / `build_signature_contract_runner_params`:
//!       - Producer payload `SignatureProducerContractPayload` (`Clone`, `Debug`, `PartialEq`, `Eq`; `pub keypair_fixtures: std::collections::BTreeMap<SigningKeyFormDescriptor, SignatureContractKeypairFixture>`, `pub regression_cases: Vec<SignatureProducerRegressionCase>` holding an ordered replay sequence executed in declared order ahead of new seeded `proptest` draws with duplicate entries permitted when merging regression suites) with `SignatureProducerContractPayloadOverrides` and `build_signature_producer_contract_payload`.
//!       - Consumer payload `SignatureConsumerContractPayload` (`Clone`, `Debug`, `PartialEq`, `Eq`; `pub keypair_fixtures: std::collections::BTreeMap<SigningKeyFormDescriptor, SignatureContractKeypairFixture>`, `pub regression_cases: Vec<SignatureConsumerRegressionCase>` holding an ordered replay sequence executed in declared order ahead of new seeded `proptest` draws with duplicate entries permitted when merging regression suites) with `SignatureConsumerContractPayloadOverrides` and `build_signature_consumer_contract_payload`.
//!     - Uniquely owned thread-safe violation error `SignatureContractViolation` (move-only `!Clone`, `!Copy`, form-descriptor-only `Debug`, `PartialEq`, `Eq`, secret-free `Display`, `std::error::Error`, `Send + Sync + 'static`, zero `Arc`/`Rc` handles and zero raw secret bytes, delegating `std::error::Error::source` solely on `InvalidKeypairFixture { reason: Some(reason), .. }`, `UnexpectedAcceptanceRefusal { refusal, .. }`, `UnexpectedCallFailure { error, .. }`, `EmittedOutputConformanceFailed { reason: Some(reason), .. }`, and `RefusalContractMismatch { actual_error, .. }`):
//!       - Precondition, fixture, and acceptance-contract variants: `InvalidProptestCasesPerForm { requested_cases: u32, max_cases: u32 }`, `UnregisteredTargetMember { identifier: SignatureIdentifier }`, `KeypairFixtureSetMismatch { expected_forms: std::collections::BTreeSet<SigningKeyFormDescriptor>, supplied_forms: std::collections::BTreeSet<SigningKeyFormDescriptor> }`, `InvalidKeypairFixture { signing_key_form: SigningKeyFormDescriptor, reason: Option<SignatureDeclarationError> }`, `UnexpectedAcceptanceRefusal { check_kind: SignatureContractCheckKind, refusal: SignatureCompositionRefusal }`, and `ExpectedAcceptanceRefusalSucceeded { check_kind: SignatureContractCheckKind, accepted: SignatureAcceptedForms }`.
//!       - Positive-path conformance variants: `UnexpectedCallFailure { check_kind: SignatureContractCheckKind, error: Box<SignatureError>, shrunk_regression: Option<SignatureContractRegressionCase> }` and `EmittedOutputConformanceFailed { check_kind: SignatureContractCheckKind, expected_form: SignatureEmittedOutputForm, actual_form: SignatureEmittedOutputForm, reason: Option<SignatureDeclarationError>, shrunk_regression: Option<SignatureContractRegressionCase> }`.
//!       - Refusal-path conformance variants: `ExpectedRefusalSucceeded { check_kind: SignatureContractCheckKind, operation: SignatureOperationKind, emitted_form: SignatureEmittedOutputForm, shrunk_regression: Option<SignatureContractRegressionCase> }` and `RefusalContractMismatch { check_kind: SignatureContractCheckKind, expected_disposition: SignatureDisposition, expected_refusal_detail: Option<SignatureRefusalDetail>, expected_single_use_recovery: bool, single_use_recovered: bool, actual_error: Box<SignatureError>, shrunk_regression: Option<SignatureContractRegressionCase> }`.
//!     - Producer contract runner `run_signature_producer_contract<'a>(deps: &'a SignatureCallDeps, params: SignatureContractRunnerParams, payload: SignatureProducerContractPayload) -> SignatureProducerContractFuture<'a>`:
//!       Paired with `SignatureProducerContractSuccessReturn` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; `{ pub member_identifier: SignatureIdentifier, pub replayed_regressions: usize, pub verified_sign_outputs: usize, pub verified_verification_receipts: usize }`), `SignatureProducerContractSuccessReturnOverrides`, `build_signature_producer_contract_success_return`, `SignatureProducerContractReturn = Result<SignatureProducerContractSuccessReturn, SignatureContractViolation>`, `SignatureProducerContractFuture<'a> = std::pin::Pin<Box<dyn std::future::Future<Output = SignatureProducerContractReturn> + Send + 'a>>`, `RunSignatureProducerContractFn`, and `mock_run_signature_producer_contract`.
//!     - Consumer contract runner `run_signature_consumer_contract<'a>(deps: &'a SignatureCallDeps, params: SignatureContractRunnerParams, payload: SignatureConsumerContractPayload) -> SignatureConsumerContractFuture<'a>`:
//!       Paired with `SignatureConsumerContractSuccessReturn` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; `{ pub member_identifier: SignatureIdentifier, pub replayed_regressions: usize, pub verified_accepted_cases: usize, pub verified_unaccepted_descriptor_refusals: usize, pub verified_bound_checks: usize, pub verified_malformed_and_invalid_refusals: usize }`), `SignatureConsumerContractSuccessReturnOverrides`, `build_signature_consumer_contract_success_return`, `SignatureConsumerContractReturn = Result<SignatureConsumerContractSuccessReturn, SignatureContractViolation>`, `SignatureConsumerContractFuture<'a> = std::pin::Pin<Box<dyn std::future::Future<Output = SignatureConsumerContractReturn> + Send + 'a>>`, `RunSignatureConsumerContractFn`, and `mock_run_signature_consumer_contract`.
//!       When constructing valid `SignatureMessageProduct` fixtures for exact-bound and just-outside-bound checks, the consumer contract runner derives each message payload length from `message_form.message_byte_bounds()` rather than a form-independent fixed byte width so exact-width message forms such as `SignatureMessageFormDescriptor::BaseChainEip712DigestIntent` (`32..=32`) never panic (`CR-03@v3`).
//!       Both contract runners keep their returned futures `Send` by performing deterministic `ChaCha` `proptest` `ValueTree` draws and `simplify`/`complicate` binary-search shrinking synchronously from `params.deterministic_seed` between `.await` points with zero `!Send` `proptest` state held across `.await`.
//!
//! Branches (`SignatureCallDeps::fmt`, `SignatureCallInput::fmt`, `SignatureCallPayload::fmt` for `std::fmt::Debug`):
//! - `BRANCH-CALL-DEBUG-SECRET-FREE`: Condition: `SignatureCallDeps`, `SignatureCallInput`, or `SignatureCallPayload` (including `SignatureCallInput::Sign` holding persistent `SigningKeyProduct` or move-only `SingleUseSigningMaterial`) is formatted via `std::fmt::Debug`.
//!   Decision: `SignatureCallDeps` formats only its sorted `BTreeMap` `SignatureIdentifier` keys, while `SignatureCallInput` and `SignatureCallPayload` delegate strictly to `ExecutionStageIdempotencyKey`, form-descriptor-only `SignatureSignInput`, and `SignatureVerifyInput` without reading or emitting raw secret signing-key bytes.
//!   Dependency: `std::fmt::Formatter::debug_struct`, `BTreeMap::keys`, `SignatureSignInput::fmt`, and `SignatureVerifyInput::fmt` from [`crate::port`].
//!   Outcome: writes secret-free diagnostic output and returns `std::fmt::Result`.
//!
//! Branches (`SignatureCallInput::operation`, `SignatureCallInput::input_forms`, `SignatureCallInput::into_unconsumed_signing_material`, `SignatureCallOutput::operation`, `SignatureCallOutput::emitted_form`, `SignatureCallOutput::scheme_id`):
//! - `BRANCH-CALL-INPUT-SIGN-PROJECTIONS-AND-RECOVERY`: Condition: `self` is `SignatureCallInput::Sign(sign_input)` queried via `operation(&self)` or `input_forms(&self)` or consumed via `into_unconsumed_signing_material(self)`.
//!   Decision: exhaustive `match` maps `operation` to `SignatureOperationKind::Sign`, inspects `sign_input.signing_material` without decoding wire bytes or consuming single-use custody (mapping `Persistent(key)` to `SignatureSigningCustodyForm::Persistent { secret_form: key.form_descriptor().secret_form_descriptor() }` and `SingleUse(material)` to `SignatureSigningCustodyForm::SingleUse { single_use_form: material.single_use_form_descriptor() }`) alongside `sign_input.message.form_descriptor()`, and delegates `into_unconsumed_signing_material` to `sign_input.signing_material.into_single_use()`.
//!   Dependency: `SigningMaterialSlot::{form_descriptor, into_single_use}`, `SigningKeyFormDescriptor::secret_form_descriptor`, `SingleUseSigningMaterial::single_use_form_descriptor`, and `SignatureMessageProduct::form_descriptor` from [`crate::declaration`], over `SignatureSigningCustodyForm` and `SignatureSignInputForms` from [`crate::acceptance`].
//!   Outcome: returns `SignatureOperationKind::Sign`, `SignatureInputForms::Sign(SignatureSignInputForms)`, or `Option<SingleUseSigningMaterial>` (`Some` for `SingleUse`, `None` for `Persistent`).
//! - `BRANCH-CALL-INPUT-VERIFY-PROJECTIONS`: Condition: `self` is `SignatureCallInput::Verify(verify_input)` queried via `operation(&self)` or `input_forms(&self)` or consumed via `into_unconsumed_signing_material(self)`.
//!   Decision: exhaustive `match` maps `operation` to `SignatureOperationKind::Verify`, projects explicit `(verifying_key_form, message_form, signature_form)` into `SignatureInputForms::Verify(SignatureVerifyInputForms)` without decoding wire bytes (requiring explicit `VerifyingKeyFormDescriptor` across all eight schemes with zero subset-only recovery), and returns `None` from `into_unconsumed_signing_material`.
//!   Dependency: `VerifyingKeyProduct::form_descriptor`, `SignatureMessageProduct::form_descriptor`, and `DigitalSignatureProduct::form_descriptor` from [`crate::declaration`], over `SignatureVerifyInputForms` from [`crate::acceptance`].
//!   Outcome: returns `SignatureOperationKind::Verify`, `SignatureInputForms::Verify(SignatureVerifyInputForms)`, or `None`.
//! - `BRANCH-CALL-OUTPUT-PROJECTIONS`: Condition: `self` is `SignatureCallOutput::DigitalSignature(sig)` or `SignatureCallOutput::VerificationReceipt(receipt)` queried via `operation(&self)`, `emitted_form(&self)`, or `scheme_id(&self)`.
//!   Decision: exhaustive `match` maps `DigitalSignature` to `SignatureOperationKind::Sign` and `SignatureEmittedOutputForm::DigitalSignature(sig.form_descriptor())`, maps `VerificationReceipt` to `SignatureOperationKind::Verify` and `SignatureEmittedOutputForm::VerificationReceipt(receipt.form_descriptor())`, and delegates `scheme_id` to `SignatureEmittedOutputForm::scheme_id`.
//!   Dependency: `DigitalSignatureProduct::form_descriptor` and `SignatureVerificationProduct::form_descriptor` from [`crate::declaration`], and `SignatureEmittedOutputForm::scheme_id` from [`crate::acceptance`].
//!   Outcome: returns the matching `SignatureOperationKind`, `SignatureEmittedOutputForm`, or `SignatureSchemeId`.
//!
//! Branches (`call_signature`):
//! - `BRANCH-CALL-UNSELECTED-IDENTIFIER@v2`: Condition: `deps.members.get(&params.identifier)` returns `None`.
//!   Decision: refuses unselected member identifier prior to decoding or port invocation, constructing `SignatureError::new` with `SignaturePreEffectDisposition::PreEffectFailure` (`SignatureRecoverableSignCause::UnselectedIdentifier` recovering `payload.input.into_unconsumed_signing_material()` by move on `Sign`, or `SignatureDisposition::PreEffectFailure` with `SignatureVerifyCause::UnselectedIdentifier` on `Verify`) attributed to `Some(payload.idempotency_key.into_stage_idempotency_key())`, and emits a structured secret-free `tracing::warn!` event inside the `signature_call` span carrying `duration_micros`, `outcome = "err"`, `disposition`, `cause_kind`, `refusal_kind`, `unselected_identifier = params.identifier.name()`, `safe_recovery_action`, and `unconsumed_signing_key_form`.
//!   Dependency: `BTreeMap::get`, `ExecutionStageIdempotencyKey::into_stage_idempotency_key` from [`boundary_wrappers::idempotency_primitives`], `SignatureCallInput::into_unconsumed_signing_material`, `SignatureError::new` from [`crate::error`], and `tracing` (`info_span!`, `warn!`, `Instrument::instrument`).
//!   Outcome: resolves to `Err(SignatureError)` with `disposition() == SignatureDisposition::PreEffectFailure`, `refusal_detail() == Some(&SignatureRefusalDetail::UnselectedIdentifier { identifier: params.identifier })`, `stage_idempotency_key() == Some(&stage_key)`, and any `SingleUseSigningMaterial` preserved unconsumed by move, with the emitted `"signature_call"` span and secret-free `tracing::warn!` outcome event verified under `#[cfg(test)]` via `telemetry_capture::capture::arm`.
//! - `BRANCH-CALL-OPERATION-OR-SLOT-FORM-REFUSED@v2`: Condition: `deps.members.get(&params.identifier)` returns `Some(member)` and pre-dispatch form validation over `(params.plan_params, payload.input.input_forms())` fails:
//!   `payload.input.operation() != params.plan_params.operation()` (blaming `SignatureSignInputSlot::SigningKey` on `Sign` input under planned `Verify` or `SignatureVerifyInputSlot::VerifyingKey` on `Verify` input under planned `Sign`);
//!   on `Sign(sign_forms)`, `!params.plan_params.layer_role().admits_scheme(sign_forms.signing_key_form.scheme_id())` (including `0` `Secp256k1` rotation/migration authority on `PqAnchorRotationAndMigration`, `X33`, and `LC08` layer scoping), `!params.plan_params.layer_role().admits_context_policy(sign_forms.signing_key_form.scheme_id(), params.plan_params.context_policy())`, or `sign_forms.signing_key_form.material_kind() != params.plan_params.layer_role().required_secret_material_kind()` (blaming `SignatureSignInputSlot::SigningKey`), or `sign_forms.message_form` disagrees with `params.plan_params` on `(layer_role, context_policy, required_replay_mode)` or `!sign_forms.message_form.admits_scheme(sign_forms.signing_key_form.scheme_id())` (blaming `SignatureSignInputSlot::MessageTranscript`);
//!   or on `Verify(verify_forms)`, `!params.plan_params.layer_role().admits_scheme(verify_forms.verifying_key_form.scheme_id())` or `!params.plan_params.layer_role().admits_context_policy(verify_forms.verifying_key_form.scheme_id(), params.plan_params.context_policy())` (blaming `SignatureVerifyInputSlot::VerifyingKey`), `verify_forms.signature_form` disagrees with `verify_forms.verifying_key_form` on `scheme_id`, `S40` `usage_isolation`, or `signature_byte_bounds_for_scheme` (blaming `SignatureVerifyInputSlot::DigitalSignature`), or `verify_forms.message_form` disagrees with `params.plan_params` on `(layer_role, context_policy, required_replay_mode)` or `!verify_forms.message_form.admits_scheme(verify_forms.verifying_key_form.scheme_id())` (blaming `SignatureVerifyInputSlot::MessageTranscript`).
//!   Decision: refuses operation or slot-form incompatibility ahead of port delegation or payload decoding (`CR-03@v3`, `S40`, `X33`, `LC08`), builds `SignatureError::new` with `SignatureDisposition::ValueRefusal` (`ReceiptFormRefusal { expected_slot }`) and `Some(stage_key)` while recovering `SingleUseSigningMaterial` unconsumed by move on `Sign`, and emits a structured secret-free `tracing::warn!` event in the `signature_call` span carrying `duration_micros`, `outcome = "err"`, `disposition`, `cause_kind`, `refusal_kind`, `expected_slot = expected_slot.name()`, `safe_recovery_action`, and `unconsumed_signing_key_form`.
//!   Dependency: `SignatureCallInput::input_forms`, `SignatureLayerRole::{admits_scheme, admits_context_policy, required_secret_material_kind}`, `SigningKeyFormDescriptor::{scheme_id, material_kind}`, `VerifyingKeyFormDescriptor::{scheme_id, usage_isolation}`, `DigitalSignatureFormDescriptor::{scheme_id, usage_isolation, signature_byte_bounds}`, and `SignatureMessageFormDescriptor::{layer_role, context_policy, required_replay_keying_mode, admits_scheme}` from [`crate::declaration`], `signature_byte_bounds_for_scheme` from [`protocol_products::intent_and_voucher_forms`], `SignatureError::new` from [`crate::error`], and `tracing`.
//!   Outcome: resolves to `Err(SignatureError)` with `disposition() == SignatureDisposition::ValueRefusal`, `refusal_detail() == Some(&SignatureRefusalDetail::ReceiptFormRefusal { expected_slot })`, `stage_idempotency_key() == Some(&stage_key)`, and any `SingleUseSigningMaterial` preserved unconsumed by move, with the emitted `"signature_call"` span and secret-free `tracing::warn!` outcome event verified under `#[cfg(test)]` via `telemetry_capture::capture::arm`.
//! - `BRANCH-CALL-SIGN-SUCCESS@v2`: Condition: `deps.members.get(&params.identifier)` returns `Some(member)`, pre-dispatch form validation succeeds with `payload.input` equal to `SignatureCallInput::Sign(sign_input)`, and `member.sign(SignatureSignParams { plan_params: params.plan_params }, SignatureSignPayload { idempotency_key: stage_key, input: sign_input }).await` returns `Ok(digital_signature)`.
//!   Decision: awaits `&dyn ISignaturePort::sign` inside the `signature_call` span holding zero lock guards across `.await`, emits a structured secret-free `tracing::info!` event carrying `duration_micros`, `outcome = "ok"`, `emitted_form = digital_signature.form_descriptor().name()`, `scheme_id = digital_signature.form_descriptor().scheme_id().name()`, and `usage_isolation = digital_signature.form_descriptor().usage_isolation().name()`, and wraps `digital_signature` in `SignatureCallOutput::DigitalSignature`.
//!   Dependency: `ISignaturePort::sign` from [`crate::port`], `ExecutionStageIdempotencyKey::into_stage_idempotency_key` from [`boundary_wrappers::idempotency_primitives`], `DigitalSignatureProduct::form_descriptor` and `DigitalSignatureFormDescriptor::{name, scheme_id, usage_isolation}` from [`crate::declaration`], `SignatureSchemeId::name` from [`protocol_products::key_commitment`], and `tracing` (`info_span!`, `info!`, `Instrument::instrument`).
//!   Outcome: resolves to `Ok(SignatureCallOutput::DigitalSignature(digital_signature))`, with the emitted `"signature_call"` span and secret-free `tracing::info!` outcome event verified under `#[cfg(test)]` via `telemetry_capture::capture::arm`.
//! - `BRANCH-CALL-VERIFY-SUCCESS@v2`: Condition: `deps.members.get(&params.identifier)` returns `Some(member)`, pre-dispatch form validation succeeds with `payload.input` equal to `SignatureCallInput::Verify(verify_input)`, and `member.verify(SignatureVerifyParams { plan_params: params.plan_params }, SignatureVerifyPayload { idempotency_key: stage_key, input: verify_input }).await` returns `Ok(verification_receipt)`.
//!   Decision: awaits `&dyn ISignaturePort::verify` inside the `signature_call` span holding zero lock guards across `.await`, emits a structured secret-free `tracing::info!` event carrying `duration_micros`, `outcome = "ok"`, `emitted_form = verification_receipt.form_descriptor().name()`, and `scheme_id = verification_receipt.form_descriptor().scheme_id().name()`, and wraps signature-byte-free `verification_receipt` in `SignatureCallOutput::VerificationReceipt`.
//!   Dependency: `ISignaturePort::verify` from [`crate::port`], `ExecutionStageIdempotencyKey::into_stage_idempotency_key` from [`boundary_wrappers::idempotency_primitives`], `SignatureVerificationProduct::form_descriptor` and `SignatureVerificationFormDescriptor::{name, scheme_id}` from [`crate::declaration`], `SignatureSchemeId::name` from [`protocol_products::key_commitment`], and `tracing` (`info_span!`, `info!`, `Instrument::instrument`).
//!   Outcome: resolves to `Ok(SignatureCallOutput::VerificationReceipt(verification_receipt))`, with the emitted `"signature_call"` span and secret-free `tracing::info!` outcome event verified under `#[cfg(test)]` via `telemetry_capture::capture::arm`.
//! - `BRANCH-CALL-MEMBER-ERROR-SURFACED@v2`: Condition: `deps.members.get(&params.identifier)` returns `Some(member)`, pre-dispatch form validation succeeds, and `member.sign(...).await` or `member.verify(...).await` returns `Err(err)` (including member-specific `ReceiptFormRefusal`, post-decode cryptographic or `S40` / `declared_context_bounds` `MemberSource` `ValueRefusal`, or hedged inner `entropy-port` `PreEffectFailure` carrying the inner error unchanged inside `OpaqueSignatureMemberError` alongside any unconsumed `SingleUseSigningMaterial`).
//!   Decision: emits a structured secret-free `tracing::warn!` event inside the `signature_call` span carrying `duration_micros`, `outcome = "err"`, `disposition = err.disposition().name()`, `cause_kind = err.cause_kind().name()`, `SignatureRefusalDetail` fields (`refusal_kind`, `expected_slot`, `unselected_identifier`, `observed_fact_kind`, `outcome_record_version`), `safe_recovery_action = err.safe_recovery_action().name()`, and `unconsumed_signing_key_form` rendered strictly as identifier and form-descriptor `.name()` spellings, and surfaces `err` unchanged without altering `OpaqueSignatureMemberError` or `unconsumed_signing_material`.
//!   Dependency: `ISignaturePort::{sign, verify}` from [`crate::port`], `SignatureError` accessors and identifier `.name()` methods from [`crate::error`], [`crate::declaration`], and [`boundary_wrappers::idempotency_primitives`], and `tracing` (`info_span!`, `warn!`, `Instrument::instrument`).
//!   Outcome: resolves to `Err(err)` unchanged, preserving `downcast_member_source`, `stage_idempotency_key`, and move recovery of any unconsumed `SingleUseSigningMaterial`, with the emitted `"signature_call"` span and secret-free `tracing::warn!` outcome event verified under `#[cfg(test)]` via `telemetry_capture::capture::arm`.
//!
//! Branches (`#[cfg(any(test, feature = "test-support"))]` `SignatureContractCheckKind::name`, `SignatureProducerRegressionSample::check_kind`, `SignatureConsumerRegressionSample::check_kind`, `SignatureContractRegressionCase::check_kind`, `SignatureContractKeypairFixture::fmt`, `SignatureContractViolation::fmt` for `std::fmt::Debug` and `std::fmt::Display`, and `SignatureContractViolation::source` for `std::error::Error`):
//! - `BRANCH-CONTRACT-IDENTIFIER-AND-VIOLATION-DIAGNOSTICS`: Condition: `SignatureContractCheckKind::name(self)` is queried on any of its six closed variants, `check_kind(&self)` is queried on `SignatureProducerRegressionSample`, `SignatureConsumerRegressionSample`, or `SignatureContractRegressionCase`, `SignatureContractKeypairFixture` is formatted via `std::fmt::Debug`, or any of the ten `SignatureContractViolation` variants is formatted via `std::fmt::Debug` or `std::fmt::Display` or queried via `std::error::Error::source`.
//!   Decision: exhaustive `match` maps each `SignatureContractCheckKind` variant to its distinct static lowercase snake-case `&'static str` and each regression sample or sum variant to its owning `SignatureContractCheckKind`, formats `SignatureContractKeypairFixture` from `signing_key_params.form_descriptor` and `verifying_key` alone without exposing secret key bytes, formats secret-free `SignatureContractViolation` diagnostics from identifier `.name()` spellings, `SignatureDeclarationError`, `SignatureCompositionRefusal`, form-descriptor-only `SignatureError`, and integer bounds alone, and delegates `Error::source` solely on `InvalidKeypairFixture { reason: Some(reason), .. }`, `UnexpectedAcceptanceRefusal { refusal, .. }`, `UnexpectedCallFailure { error, .. }`, `EmittedOutputConformanceFailed { reason: Some(reason), .. }`, and `RefusalContractMismatch { actual_error, .. }`.
//!   Dependency: identifier `.name()` methods from [`crate::declaration`], [`crate::error`], and [`crate::acceptance`], `SignatureDeclarationError::fmt` from [`crate::declaration`], `SignatureError::fmt` from [`crate::error`], and `SignatureCompositionRefusal::fmt` from [`crate::acceptance`].
//!   Outcome: returns the distinct `&'static str` spelling or `SignatureContractCheckKind`, writes secret-free diagnostic text returning `std::fmt::Result`, or returns `Some(&SignatureDeclarationError)` / `Some(&SignatureCompositionRefusal)` / `Some(&SignatureError)` / `None` from `Error::source`.
//!
//! Branches (`#[cfg(any(test, feature = "test-support"))]` `run_signature_producer_contract`):
//! - `BRANCH-PRODUCER-CONTRACT-PRECONDITION-OR-FIXTURE-INVALID`: Condition: `params.proptest_cases_per_form == 0` or `> MAX_SIGNATURE_CONTRACT_PROPTEST_CASES`, `!deps.members.contains_key(&params.declaration.member_identifier())`, `payload.keypair_fixtures` keys disagree with `params.declaration.accepted_signing_key_forms()`, or a supplied `SignatureContractKeypairFixture` fails `SigningKeyProduct::{try_new, decode_receipt}`, `SingleUseSigningMaterial::try_new`, `VerifyingKeyProduct::decode_receipt` (`reason: Some(SignatureDeclarationError)`), or cross-product key/component commitment agreement (`S40`, `reason: None`).
//!   Decision: refuses out-of-bounds sample count, unregistered target member, incomplete or extra keypair fixture set, or inconsistent keypair fixture before running contract samples.
//!   Dependency: `BTreeMap::contains_key`, `SignatureMemberDeclaration::{member_identifier, accepted_signing_key_forms}`, `SigningKeyProduct::{try_new, decode_receipt}`, `SingleUseSigningMaterial::try_new`, and `VerifyingKeyProduct::decode_receipt` from [`crate::declaration`].
//!   Outcome: resolves to `Err(SignatureContractViolation)` (`InvalidProptestCasesPerForm`, `UnregisteredTargetMember`, `KeypairFixtureSetMismatch`, or `InvalidKeypairFixture`).
//! - `BRANCH-PRODUCER-CONTRACT-OUTPUT-VIOLATION`: Condition: preconditions and fixtures validate, and a replayed `SignatureProducerRegressionCase` or seeded `arb_signature_message_product_for_form` sample across accepted `(SigningKeyFormDescriptor, SignatureSigningCustodyForm, SignatureMessageFormDescriptor)` `Sign` or related `(VerifyingKeyProduct, SignatureMessageProduct, DigitalSignatureProduct)` `Verify` combinations fails `accept_signature_forms`, returns `Err(SignatureError)` from `call_signature`, emits a wrong output form descriptor, fails `DigitalSignatureProduct::decode_receipt` or `SignatureVerificationProduct::decode_receipt`, or violates `SignatureOutputFormInheritance` or `signature_byte_bounds_for_scheme` (`BYTES64_IDENTIFIER_BYTES` commitment inheritance and `X33` explicit-nonce `SignatureReplayBinding` inheritance included).
//!   Decision: reduces any failing `proptest` sample synchronously from `params.deterministic_seed` via `ValueTree::{simplify, complicate}` binary-search shrinking into `Some(SignatureContractRegressionCase::Producer(...))` and reports the exact producer conformance failure while carrying any unexpected `SignatureError` unchanged inside `Box<SignatureError>`.
//!   Dependency: `accept_signature_forms` from [`crate::acceptance`], `call_signature`, `arb_signature_message_product_for_form`, `DigitalSignatureProduct::decode_receipt`, and `SignatureVerificationProduct::decode_receipt` from [`crate::declaration`], and `signature_byte_bounds_for_scheme` from [`protocol_products::intent_and_voucher_forms`].
//!   Outcome: resolves to `Err(SignatureContractViolation)` (`UnexpectedAcceptanceRefusal`, `UnexpectedCallFailure`, or `EmittedOutputConformanceFailed` carrying `shrunk_regression`).
//! - `BRANCH-PRODUCER-CONTRACT-ALL-CHECKS-PASS`: Condition: preconditions and fixtures validate, and every replayed `SignatureProducerRegressionCase` and seeded `proptest` sample across every accepted `Sign` (both `Persistent` and `SingleUse` custody) and related `Verify` input combination emits an output matching the `accept_signature_forms`-computed form descriptor, passing `decode_receipt`, and satisfying `SignatureOutputFormInheritance`.
//!   Decision: accumulates `replayed_regressions`, `verified_sign_outputs`, and `verified_verification_receipts` via `usize::saturating_add` (saturating diagnostic verification counters at `usize::MAX` without panicking under `--all-features`).
//!   Dependency: `accept_signature_forms` from [`crate::acceptance`], `call_signature`, `arb_signature_message_product_for_form`, `DigitalSignatureProduct::decode_receipt`, and `SignatureVerificationProduct::decode_receipt` from [`crate::declaration`].
//!   Outcome: resolves to `Ok(SignatureProducerContractSuccessReturn)`.
//!
//! Branches (`#[cfg(any(test, feature = "test-support"))]` `run_signature_consumer_contract`):
//! - `BRANCH-CONSUMER-CONTRACT-PRECONDITION-OR-FIXTURE-INVALID`: Condition: `params.proptest_cases_per_form == 0` or `> MAX_SIGNATURE_CONTRACT_PROPTEST_CASES`, `!deps.members.contains_key(&params.declaration.member_identifier())`, `payload.keypair_fixtures` keys disagree with `params.declaration.accepted_signing_key_forms()`, or a supplied `SignatureContractKeypairFixture` fails `SigningKeyProduct::{try_new, decode_receipt}`, `SingleUseSigningMaterial::try_new`, `VerifyingKeyProduct::decode_receipt` (`reason: Some(SignatureDeclarationError)`), or cross-product key/component commitment agreement (`S40`, `reason: None`).
//!   Decision: refuses invalid sample count, missing member registration, or invalid keypair fixtures ahead of consumer contract execution.
//!   Dependency: `BTreeMap::contains_key`, `SignatureMemberDeclaration::{member_identifier, accepted_signing_key_forms}`, `SigningKeyProduct::{try_new, decode_receipt}`, `SingleUseSigningMaterial::try_new`, and `VerifyingKeyProduct::decode_receipt` from [`crate::declaration`].
//!   Outcome: resolves to `Err(SignatureContractViolation)` (`InvalidProptestCasesPerForm`, `UnregisteredTargetMember`, `KeypairFixtureSetMismatch`, or `InvalidKeypairFixture`).
//! - `BRANCH-CONSUMER-CONTRACT-ACCEPTANCE-OR-REFUSAL-VIOLATION`: Condition: preconditions and fixtures validate, and any consumer contract obligation fails:
//!   an accepted form or exact-bound `declared_context_bounds` / disjoint `S40` `DeclaredComponentExclusions` case fails `accept_signature_forms`, returns `Err(SignatureError)`, or emits non-conforming output;
//!   an unaccepted variant of `SigningKeyFormDescriptor::ALL`, `VerifyingKeyFormDescriptor::ALL`, `SignatureMessageFormDescriptor::ALL` (`0` `Secp256k1` rotation/migration authority `X33`, `LC08` ingest scoping), or `DigitalSignatureFormDescriptor::ALL`, an operation mismatch, or an unselected `SignatureIdentifier` succeeds or returns the wrong refusal disposition/detail;
//!   an incompatible `SignatureSigningCustodyForm` (`SecretCustodyClass::MemoryOnly` from [`boundary_wrappers::secret_wrapper`], `SingleUseScope::{AssetScope, EntitlementScope}`, or `SingleUsePayloadKind::Public` from [`boundary_wrappers::single_use_wrapper`]) or `SignatureProtocolFormBinding` (`PrincipalIdFormDescriptor` from [`protocol_products::deployment_identity`], `HandshakeKeyCommitmentFormDescriptor`, `PqKeyCommitmentFormDescriptor`, or `DidDocumentAnchorFormDescriptor` from [`protocol_products::key_commitment`], or `SignedIntentFormDescriptor` or `ClaimVoucherFormDescriptor` from [`protocol_products::intent_and_voucher_forms`]) is accepted by `accept_signature_forms`;
//!   a just-outside-bound `declared_context_bounds` (`min - 1`, `max + 1`) or `S40` excluded-commitment collision succeeds or returns non-`ValueRefusal`;
//!   or a replayed `SignatureConsumerRegressionCase`, `arb_malformed_*` sample, tampered message, bit-flipped signature, or cross-slot key-commitment mismatch succeeds, returns non-`ValueRefusal`, or loses unconsumed `SingleUseSigningMaterial` move recovery.
//!   Decision: shrinks any failing `proptest` `ValueTree` synchronously from `params.deterministic_seed` into `Some(SignatureContractRegressionCase::Consumer(...))` and reports the exact consumer violation while carrying any unexpected or mismatched `SignatureError` unchanged inside `Box<SignatureError>`.
//!   Dependency: `accept_signature_forms` from [`crate::acceptance`], `call_signature`, `arb_signature_message_product_for_form` and `arb_malformed_*` from [`crate::declaration`], and `SignatureError::{has_unconsumed_signing_material, take_unconsumed_signing_material, into_unconsumed_signing_material}` from [`crate::error`].
//!   Outcome: resolves to `Err(SignatureContractViolation)` (`UnexpectedAcceptanceRefusal`, `ExpectedAcceptanceRefusalSucceeded`, `UnexpectedCallFailure`, `EmittedOutputConformanceFailed`, `ExpectedRefusalSucceeded`, or `RefusalContractMismatch`).
//! - `BRANCH-CONSUMER-CONTRACT-ALL-CHECKS-PASS@v2`: Condition: preconditions and fixtures validate, and every replayed consumer regression, accepted form and related multi-input tuple, closed unaccepted form-descriptor refusal, exact-bound acceptance and just-outside-bound refusal (`declared_context_bounds` and `S40` component exclusions, deriving each bound-check message payload length from `message_form.message_byte_bounds()` rather than a form-independent fixed byte width so exact-width forms such as `SignatureMessageFormDescriptor::BaseChainEip712DigestIntent` (`32..=32`) never panic, `CR-03@v3`), and `arb_malformed_*` / tampered-value `ValueRefusal` (with intact `SingleUseSigningMaterial` move recovery on `Sign`) passes.
//!   Decision: constructs valid bound-check message payloads sized within `message_form.message_byte_bounds()` and accumulates `replayed_regressions`, `verified_accepted_cases`, `verified_unaccepted_descriptor_refusals`, `verified_bound_checks`, and `verified_malformed_and_invalid_refusals` via `usize::saturating_add` (saturating diagnostic verification counters at `usize::MAX` without panicking under `--all-features`).
//!   Dependency: `accept_signature_forms` from [`crate::acceptance`], `call_signature`, `SignatureMessageFormDescriptor::message_byte_bounds`, `arb_signature_message_product_for_form`, and `arb_malformed_*` from [`crate::declaration`], and `SignatureError::into_unconsumed_signing_material` from [`crate::error`].
//!   Outcome: resolves to `Ok(SignatureConsumerContractSuccessReturn)`.
//!
//! Branches (canonical closed-set and ordered-bundle `Ord` ordering across `SignatureCallParams`, `#[cfg(any(test, feature = "test-support"))]` `SignatureContractCheckKind`, `SignatureContractRunnerParams`, `SignatureProducerContractSuccessReturn`, and `SignatureConsumerContractSuccessReturn`):
//! - `BRANCH-CLOSED-SET-ORDER`: Condition: `SignatureContractCheckKind::ALL` and ordered bundles (`SignatureCallParams`, `SignatureContractRunnerParams`, `SignatureProducerContractSuccessReturn`, `SignatureConsumerContractSuccessReturn`) are compared through `PartialOrd` / `Ord` across adjacent variants and single-field variations or inserted into `BTreeSet`.
//!   Decision: derived `Ord` ranks `SignatureContractCheckKind::ALL` in strictly ascending declared variant order and orders ordered struct bundles deterministically by their carried fields in declared field order.
//!   Dependency: `Ord::cmp`.
//!   Outcome: returns deterministic `std::cmp::Ordering` with `SignatureContractCheckKind::ALL` and `BTreeSet` iteration orders matching identically in strictly ascending order.

mod interface;
#[cfg(any(test, feature = "test-support"))]
mod interface_contract;
#[cfg(any(test, feature = "test-support"))]
mod mock;
#[cfg(any(test, feature = "test-support"))]
mod mock_consumer_bindings;
#[cfg(any(test, feature = "test-support"))]
mod mock_consumer_bounds;
#[cfg(any(test, feature = "test-support"))]
mod mock_consumer_malformed;
#[cfg(any(test, feature = "test-support"))]
mod mock_consumer_phases;
#[cfg(any(test, feature = "test-support"))]
mod mock_consumer_runner;
#[cfg(any(test, feature = "test-support"))]
mod mock_contract;
#[cfg(any(test, feature = "test-support"))]
mod mock_eval;
#[cfg(any(test, feature = "test-support"))]
mod mock_producer_runner;
#[cfg(any(test, feature = "test-support"))]
mod mock_shrinking;
#[cfg(any(test, feature = "test-support"))]
mod mock_violation_fmt;
mod projections;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_call_dispatch;
#[cfg(test)]
mod test_call_execution;
#[cfg(test)]
mod test_consumer_contract;
#[cfg(test)]
mod test_contract_diagnostics;
#[cfg(test)]
mod test_producer_contract;
#[cfg(test)]
mod test_reference_fixtures;
#[cfg(test)]
mod test_reference_port;

use tracing::Instrument;

use crate::error::{
    SignatureDisposition, SignatureError, SignatureErrorClassification, SignatureErrorParams,
    SignaturePreEffectDisposition, SignatureRecoverableSignCause, SignatureVerifyCause,
};
use crate::port::{
    SignatureSignParams, SignatureSignPayload, SignatureVerifyParams, SignatureVerifyPayload,
};

pub use self::interface::{
    CallSignatureFn, SignatureCallDeps, SignatureCallFuture, SignatureCallInput,
    SignatureCallOutput, SignatureCallParams, SignatureCallPayload, SignatureCallReturn,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::interface_contract::{
    DEFAULT_SIGNATURE_CONTRACT_PROPTEST_CASES, MAX_SIGNATURE_CONTRACT_PROPTEST_CASES,
    RunSignatureConsumerContractFn, RunSignatureProducerContractFn,
    SignatureConsumerContractFuture, SignatureConsumerContractPayload,
    SignatureConsumerContractReturn, SignatureConsumerContractSuccessReturn,
    SignatureConsumerRegressionCase, SignatureConsumerRegressionSample, SignatureContractCheckKind,
    SignatureContractKeypairFixture, SignatureContractRegressionCase,
    SignatureContractRunnerParams, SignatureContractViolation, SignatureProducerContractFuture,
    SignatureProducerContractPayload, SignatureProducerContractReturn,
    SignatureProducerContractSuccessReturn, SignatureProducerRegressionCase,
    SignatureProducerRegressionSample,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock::{
    SignatureCallDepsOverrides, SignatureCallParamsOverrides, SignatureCallPayloadOverrides,
    build_signature_call_deps, build_signature_call_params, build_signature_call_payload,
    mock_call_signature,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock_consumer_runner::run_signature_consumer_contract;
#[cfg(any(test, feature = "test-support"))]
pub use self::mock_contract::{
    SignatureConsumerContractPayloadOverrides, SignatureConsumerContractSuccessReturnOverrides,
    SignatureConsumerRegressionCaseOverrides, SignatureContractKeypairFixtureOverrides,
    SignatureContractRunnerParamsOverrides, SignatureProducerContractPayloadOverrides,
    SignatureProducerContractSuccessReturnOverrides, SignatureProducerRegressionCaseOverrides,
    build_signature_consumer_contract_payload, build_signature_consumer_contract_success_return,
    build_signature_consumer_regression_case, build_signature_contract_keypair_fixture,
    build_signature_contract_runner_params, build_signature_producer_contract_payload,
    build_signature_producer_contract_success_return, build_signature_producer_regression_case,
    mock_run_signature_consumer_contract, mock_run_signature_producer_contract,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock_producer_runner::run_signature_producer_contract;

use self::projections::{
    CallElapsedTimer, emit_call_error_event, encode_lower_hex, find_refused_sign_slot,
    find_refused_verify_slot,
};

/// Primary `signature-port` family call entrypoint dispatching `Sign` and `Verify` stages through `&dyn ISignaturePort` inside a structured `signature_call` `tracing` span (`CR-03`, `LC08`, `S40`, `X33`).
pub fn call_signature<'a>(
    deps: &'a SignatureCallDeps,
    params: SignatureCallParams,
    payload: SignatureCallPayload,
) -> SignatureCallFuture<'a> {
    let run_key_hex = encode_lower_hex(payload.idempotency_key.correlation_id());
    let stage_id_hex = encode_lower_hex(payload.idempotency_key.stage_identity_digest());
    let execution_scope = payload.idempotency_key.execution_scope_kind().name();
    let member_identifier = params.identifier.name();
    let operation = payload.input.operation().name();
    let span = tracing::info_span!(
        "signature_call",
        run_key = run_key_hex.as_str(),
        stage_id = stage_id_hex.as_str(),
        execution_scope = execution_scope,
        member_identifier = member_identifier,
        operation = operation,
    );
    Box::pin(
        async move {
            let timer = CallElapsedTimer::start();
            let stage_key = payload.idempotency_key.into_stage_idempotency_key();

            let Some(member) = deps.members.get(&params.identifier) else {
                let err = match payload.input {
                    SignatureCallInput::Sign(sign_input) => {
                        SignatureError::new(SignatureErrorParams {
                            member_identifier: params.identifier,
                            stage_idempotency_key: Some(stage_key),
                            classification: SignatureErrorClassification::SignPreEffect {
                                disposition: SignaturePreEffectDisposition::PreEffectFailure,
                                cause: SignatureRecoverableSignCause::UnselectedIdentifier,
                                unconsumed_signing_material: sign_input
                                    .signing_material
                                    .into_single_use(),
                            },
                        })
                    }
                    SignatureCallInput::Verify(_) => SignatureError::new(SignatureErrorParams {
                        member_identifier: params.identifier,
                        stage_idempotency_key: Some(stage_key),
                        classification: SignatureErrorClassification::Verify {
                            disposition: SignatureDisposition::PreEffectFailure,
                            cause: SignatureVerifyCause::UnselectedIdentifier,
                        },
                    }),
                };
                emit_call_error_event(&err, timer.elapsed_micros());
                return Err(err);
            };

            match payload.input {
                SignatureCallInput::Sign(sign_input) => {
                    let sign_forms = SignatureCallInput::project_sign_forms(&sign_input);
                    if let Some(expected_slot) =
                        find_refused_sign_slot(&params.plan_params, sign_forms)
                    {
                        let err = SignatureError::new(SignatureErrorParams {
                            member_identifier: params.identifier,
                            stage_idempotency_key: Some(stage_key),
                            classification: SignatureErrorClassification::SignPreEffect {
                                disposition: SignaturePreEffectDisposition::ValueRefusal,
                                cause: SignatureRecoverableSignCause::ReceiptFormRefusal {
                                    expected_slot,
                                },
                                unconsumed_signing_material: sign_input
                                    .signing_material
                                    .into_single_use(),
                            },
                        });
                        emit_call_error_event(&err, timer.elapsed_micros());
                        return Err(err);
                    }

                    let sign_outcome = member
                        .sign(
                            SignatureSignParams {
                                plan_params: params.plan_params,
                            },
                            SignatureSignPayload {
                                idempotency_key: stage_key,
                                input: sign_input,
                            },
                        )
                        .await;
                    match sign_outcome {
                        Ok(digital_signature) => {
                            let form = digital_signature.form_descriptor();
                            tracing::info!(
                                duration_micros = timer.elapsed_micros(),
                                outcome = "ok",
                                emitted_form = form.name(),
                                scheme_id = form.scheme_id().name(),
                                usage_isolation = form.usage_isolation().name(),
                                "signature call succeeded"
                            );
                            Ok(SignatureCallOutput::DigitalSignature(digital_signature))
                        }
                        Err(err) => {
                            emit_call_error_event(&err, timer.elapsed_micros());
                            Err(err)
                        }
                    }
                }
                SignatureCallInput::Verify(verify_input) => {
                    let verify_forms = SignatureCallInput::project_verify_forms(&verify_input);
                    if let Some(expected_slot) =
                        find_refused_verify_slot(&params.plan_params, verify_forms)
                    {
                        let err = SignatureError::new(SignatureErrorParams {
                            member_identifier: params.identifier,
                            stage_idempotency_key: Some(stage_key),
                            classification: SignatureErrorClassification::Verify {
                                disposition: SignatureDisposition::ValueRefusal,
                                cause: SignatureVerifyCause::ReceiptFormRefusal { expected_slot },
                            },
                        });
                        emit_call_error_event(&err, timer.elapsed_micros());
                        return Err(err);
                    }

                    let verify_outcome = member
                        .verify(
                            SignatureVerifyParams {
                                plan_params: params.plan_params,
                            },
                            SignatureVerifyPayload {
                                idempotency_key: stage_key,
                                input: verify_input,
                            },
                        )
                        .await;
                    match verify_outcome {
                        Ok(verification_receipt) => {
                            let form = verification_receipt.form_descriptor();
                            tracing::info!(
                                duration_micros = timer.elapsed_micros(),
                                outcome = "ok",
                                emitted_form = form.name(),
                                scheme_id = form.scheme_id().name(),
                                "signature call succeeded"
                            );
                            Ok(SignatureCallOutput::VerificationReceipt(
                                verification_receipt,
                            ))
                        }
                        Err(err) => {
                            emit_call_error_event(&err, timer.elapsed_micros());
                            Err(err)
                        }
                    }
                }
            }
        }
        .instrument(span),
    )
}
