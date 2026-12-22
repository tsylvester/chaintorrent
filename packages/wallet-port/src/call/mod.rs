//! Single external wallet family call entrypoint and `test-support` producer and consumer contract runners over [`crate::declaration`], [`crate::error`], [`crate::port`], [`crate::acceptance`], [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`boundary_wrappers::idempotency_primitives`], [`protocol_products::deployment_identity`], [`protocol_products::key_commitment`], and [`protocol_products::intent_and_voucher_forms`].
//!
//! This folder owns the sole family call entrypoint (`call_wallet`) into `wallet-port` together with `#[cfg(any(test, feature = "test-support"))]` reusable producer-contract (`run_wallet_producer_contract`) and consumer-contract (`run_wallet_consumer_contract`) test runners consumed by `wallet-port/port_substitute`, `adapter-wallet-eip1193`, `adapter-wallet-walletconnect`, application stage concretes, and composition roots, with zero concrete, adapter, browser-provider, WalletConnect relay, or JSON-RPC wire types leaked across the family boundary.
//! Callers never receive a concrete or adapter directly: `call_wallet` dispatches by `WalletIdentifier` (`eip1193`, `walletconnect`) across an ordered `BTreeMap` of registered `IWalletPort` handles paired with their `WalletMemberDeclaration`s, and enforces signing-only external wallet secret and single-use isolation (`IW-07`) plus pre-decode slot-form acceptance (`accept_wallet_forms` over [`crate::acceptance`]) ahead of port invocation.
//! `WalletIdentifier::Eip1193` stays strictly scoped to classical-launch `Base` `eip155:<chain_id>` `EIP-712` (`eth_signTypedData_v4`), while `WalletIdentifier::WalletConnect` admits `Base` `eip155:<chain_id>` `EIP-712` and post-quantum `Chain_PQ` `chainpq:<chain_id>` `WalletConnect v2` `ct_signIntent` (`512`-bit `ML-DSA-87` over `64`-byte `ProtocolBytes64` principals, `BS32`); `call_wallet` preserves unconsumed `SingleUseWrapper` presence-confirmation tickets by move on every pre-dispatch or port refusal and verifies post-port output form and receipt conformance before returning `WalletOutput` or `WalletError` directly.
//! Because external intent signing mutates neither ledger state nor local key custody (`WalletEffectPosture::SigningOnlyNonIrreversible`, `performs_irreversible_effect() == false`), `call_wallet` accepts `WalletInvocationEnvelope::Fresh(WalletInput)` alone, takes zero durable `idempotency-store-port` custody, and exposes zero `reconcile` surface.
//!
//! Requirements:
//! - `IW-07`
//! - `BS32`
//!
//! Architectural surface and owned types (with zero shared prefix or suffix across every enum's variants, zero production `Default`, and zero `Arc`/`Rc` shared ownership inside boundary payloads or errors):
//! - Production member-registration, four-slot family-call parameter/payload, and direct `Send`-future signature types:
//!   - `WalletPortHandle = std::sync::Arc<dyn IWalletPort>` over `IWalletPort` from [`crate::port`]:
//!     - Rationale: holds the dynamically dispatchable `Send + Sync` port handle inside `WalletCallDeps` so composition roots share stateful external-wallet adapter sessions (`adapter-wallet-eip1193`, `adapter-wallet-walletconnect`, and `test-support` `wallet-port/port_substitute`) across concurrent DAG stages without concrete-type leakage or lifetime parameters on `WalletCallFn`.
//!   - `WalletRegisteredMember` (`Clone`, `Send + Sync + 'static`, custom `std::fmt::Debug` rendering `declaration` alongside a static opaque-port label without requiring `Debug` on `dyn IWalletPort`; `{ pub declaration: WalletMemberDeclaration, pub port: WalletPortHandle }`), pairing a member's `WalletMemberDeclaration` from [`crate::declaration`] with its `IWalletPort` handle so `call_wallet` evaluates `accept_wallet_forms` against the registered declaration ahead of invoking the port.
//!   - `WalletMemberMap = std::collections::BTreeMap<WalletIdentifier, WalletRegisteredMember>`, keying registered members in deterministic `WalletIdentifier` (`Eip1193`, `WalletConnect`) `Ord` order (`HashMap` forbidden).
//!   - `WalletCallDeps` (`Clone`, `Debug`, `Send + Sync + 'static`; `{ pub members: WalletMemberMap }`), holding only the registered `IWalletPort` members called by `call_wallet` (admitting an empty `BTreeMap` under the default local-custody daemon profile where no external wallet provider is configured per `IW-07`).
//!   - `WalletCallParams` (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; `{ pub identifier: WalletIdentifier, pub plan_params: WalletStagePlanParams }` over [`crate::declaration`]), pairing the selected `WalletIdentifier` with fold-admitted `WalletStagePlanParams` while keeping collaborator handles strictly in `WalletCallDeps` and deriving total `Ord` for `BTreeSet` / `BTreeMap` participation.
//!   - `WalletCallPayload` (move-only `!Clone`, `!Copy`, `Debug`, `Send + Sync + 'static`, and `#[cfg(any(test, feature = "test-support"))]` `PartialEq` and `Eq`; `{ pub execution_context: WalletExecutionContext, pub envelope: WalletInvocationEnvelope }`):
//!     - Pairs `WalletExecutionContext` from [`crate::declaration`] (`ExecutionStageIdempotencyKey` and `InputFingerprint` from [`boundary_wrappers::idempotency_primitives`]) with `WalletInvocationEnvelope` (`Fresh(WalletInput)` alone, zero `ResumeByKey` because `wallet-port` is non-irreversible) from [`crate::port`], carrying optional `HandshakeKeyCommitment` and `PqKeyCommitment` from [`protocol_products::key_commitment`], optional `PresenceConfirmationNonce` `SingleUseWrapper` from [`boundary_wrappers::single_use_wrapper`], and optional `VerificationSecret` `SecretWrapper` from [`boundary_wrappers::secret_wrapper`].
//!   - `WalletCallReturn = Result<WalletOutput, WalletError>`, returning move-only `WalletOutput` from [`crate::declaration`] (carrying verified `WalletSessionBinding`, optional move-only `SignedIntentProduct` from [`protocol_products::intent_and_voucher_forms`], and optional `SingleUseCommitReceipt` from [`boundary_wrappers::single_use_wrapper`]) or thread-safe `WalletError` from [`crate::error`] directly with zero per-function return wrapper.
//!   - `WalletCallFuture<'a> = std::pin::Pin<Box<dyn std::future::Future<Output = WalletCallReturn> + Send + 'a>>`, `WalletCallFn = for<'a> fn(&'a WalletCallDeps, WalletCallParams, WalletCallPayload) -> WalletCallFuture<'a>`, and primary entrypoint `pub fn call_wallet<'a>(deps: &'a WalletCallDeps, params: WalletCallParams, payload: WalletCallPayload) -> WalletCallFuture<'a>`:
//!     - Runs inside a `tracing` span carrying run-key `correlation_id`, `stage_identity_digest`, execution-key scope (`ExecutionIdempotencyScopeKind::name`), caller-supplied `issued_at_unix_millis`, `WalletOperationKind::name`, and `WalletIdentifier::name`, and emits structured outcome events carrying monotonic elapsed `duration_micros` and, on error, `WalletDisposition::name`, `WalletFailedCapability::name`, `WalletRecoveryAction::name`, and `refusal_detail` rendered from closed identifiers and form descriptors (or `"opaque_member_source"` when no family-level refusal detail is present), with zero `Debug` keys, zero raw secret bytes, zero ambient wall-clock `SystemTime` reads, and zero lock guards or `RefCell` borrows held across `.await`.
//! - Behind `#[cfg(any(test, feature = "test-support"))]`:
//!   - `PartialEq` and `Eq` on move-only `WalletCallPayload` (delegating to `WalletExecutionContext` and `WalletInvocationEnvelope` test-configuration constant-time equality), alongside bounded contract-runner case-count constants `MIN_WALLET_CONTRACT_PROPTEST_CASES` (`1_u32`) and `MAX_WALLET_CONTRACT_PROPTEST_CASES` (`256_u32`).
//!   - Reusable four-slot `Send`-future producer-contract test runner `run_wallet_producer_contract<'a>(deps: &'a WalletProducerContractDeps, params: WalletProducerContractParams, payload: WalletProducerContractPayload) -> WalletProducerContractFuture<'a>` (`WalletProducerContractReturn = Result<WalletProducerContractSuccessReturn, WalletProducerContractError>`, `WalletProducerContractFuture<'a> = std::pin::Pin<Box<dyn std::future::Future<Output = WalletProducerContractReturn> + Send + 'a>>`, `WalletProducerContractFn`):
//!     - Rationale: returns a heap-allocated `Send` future and materializes `proptest` samples synchronously ahead of `.await` points so downstream async adapter test targets (`adapter-wallet-eip1193`, `adapter-wallet-walletconnect`) and `wallet-port/port_substitute` await port futures natively without blocking executor threads or holding `!Send` `proptest` value trees across `.await`.
//!     - Closed check identifier `WalletProducerContractCheck` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; `InspectActiveSessionOutput` `"inspect_active_session_output"`, `SignExplicitNonceIntentOutput` `"sign_explicit_nonce_intent_output"`, `UnsignedIntentTranscriptInvariance` `"unsigned_intent_transcript_invariance"`, `PresenceTicketOutputCommitReceipt` `"presence_ticket_output_commit_receipt"`, `ALL: [Self; 4]`, `const fn name(self) -> &'static str`).
//!     - Cloneable persisted regression fixture `WalletProducerRegressionCase` (`Clone`, `Debug`, `PartialEq`, `Eq`; `{ pub check: WalletProducerContractCheck, pub plan_params: WalletStagePlanParams, pub execution_context: WalletExecutionContext, pub session_binding: WalletSessionBinding, pub signing_request: Option<WalletSigningRequest>, pub signer_key_commitment: Option<HandshakeKeyCommitment>, pub pq_rotation_anchor: Option<PqKeyCommitment>, pub presence_ticket_bytes: Option<Vec<u8>>, pub session_auth_bytes: Option<Vec<u8>> }`) materializing fresh move-only `WalletInput` values on replay.
//!     - Slot and return structs: `WalletProducerContractDeps` (`Clone`, `Debug`, `Send + Sync + 'static`; `{ pub call_deps: WalletCallDeps }`), `WalletProducerContractParams` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; `{ pub identifier: WalletIdentifier, pub proptest_cases: u32, pub seed: [u8; 32] }`), `WalletProducerContractPayload` (`Clone`, `Debug`, `PartialEq`, `Eq`; `{ pub regression_cases: Vec<WalletProducerRegressionCase> }`, `Vec` preserving deterministic replay sequence order ahead of seeded generation), and `WalletProducerContractSuccessReturn` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; `{ pub cases_verified: u32 }`).
//!     - Compact uniquely owned thread-safe error `WalletProducerContractError` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`):
//!       - Parameter, registration, and fixture variants: `InvalidProptestCaseCount { min_cases: u32, max_cases: u32, actual_cases: u32 }`, `UnregisteredTargetMember { identifier: WalletIdentifier }`, `DeclarationKeyMismatch { key: WalletIdentifier, declared_member: WalletIdentifier }`, `SeedGenerationFailed { check: WalletProducerContractCheck, reason: String }`, and `CaseCounterOverflow`.
//!       - Output conformance and invariance variants: `AcceptedCallRefused { check: WalletProducerContractCheck, disposition: WalletDisposition, failed_capability: WalletFailedCapability }`, `OutputFormMismatch { check: WalletProducerContractCheck, expected_forms: Box<WalletOutputForms>, actual_forms: Box<WalletOutputForms> }`, `VerifiedSessionConformanceFailed { check: WalletProducerContractCheck, error: Box<WalletDeclarationError> }`, `SignedIntentConformanceFailed { check: WalletProducerContractCheck, error: Box<IntentAndVoucherFormsError> }`, `UnsignedFieldsAltered { check: WalletProducerContractCheck, expected_nonce: IntentNonce, actual_nonce: IntentNonce }`, and `PresenceCommitReceiptMismatch { check: WalletProducerContractCheck, expected: Option<SingleUseCommitReceipt>, actual: Option<SingleUseCommitReceipt> }`.
//!   - Reusable four-slot `Send`-future consumer-contract test runner `run_wallet_consumer_contract<'a>(deps: &'a WalletConsumerContractDeps, params: WalletConsumerContractParams, payload: WalletConsumerContractPayload) -> WalletConsumerContractFuture<'a>` (`WalletConsumerContractReturn = Result<WalletConsumerContractSuccessReturn, WalletConsumerContractError>`, `WalletConsumerContractFuture<'a> = std::pin::Pin<Box<dyn std::future::Future<Output = WalletConsumerContractReturn> + Send + 'a>>`, `WalletConsumerContractFn`):
//!     - Closed check identifier `WalletConsumerContractCheck` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; `AcceptedFormsAndBoundsSucceed` `"accepted_forms_and_bounds_succeed"`, `UnacceptedDescriptorVariantsRefused` `"unaccepted_descriptor_variants_refused"`, `JustOutsideDeclaredBoundsRefused` `"just_outside_declared_bounds_refused"`, `MalformedEncodingsRefusedWithTicketRecovery` `"malformed_encodings_refused_with_ticket_recovery"`, `ALL: [Self; 4]`, `const fn name(self) -> &'static str`).
//!     - Cloneable wrapper-fixture descriptors: `WalletConsumerTicketFixture` (`Clone`, `Debug`, `PartialEq`, `Eq`; `{ pub form_descriptor: SingleUseFormDescriptor, pub payload_bytes: Vec<u8> }`) and `WalletConsumerSecretFixture` (`Clone`, `Debug`, `PartialEq`, `Eq`; `{ pub form_descriptor: SecretFormDescriptor, pub secret_bytes: Vec<u8> }`).
//!     - Cloneable consumer case records and regression fixtures: `WalletConsumerAdmittedCase` (`Clone`, `Debug`, `PartialEq`, `Eq`; `{ pub plan_params: WalletStagePlanParams, pub session_binding: WalletSessionBinding, pub signing_request: Option<WalletSigningRequest>, pub signer_key_commitment: Option<HandshakeKeyCommitment>, pub pq_rotation_anchor: Option<PqKeyCommitment>, pub presence_ticket_bytes: Option<Vec<u8>>, pub session_auth_bytes: Option<Vec<u8>> }`) and `WalletConsumerRefusalCase` (`Clone`, `Debug`, `PartialEq`, `Eq`; `{ pub plan_params: WalletStagePlanParams, pub operation: WalletOperationKind, pub session_binding: WalletSessionBinding, pub signing_request: Option<WalletSigningRequest>, pub signer_key_commitment: Option<HandshakeKeyCommitment>, pub pq_rotation_anchor: Option<PqKeyCommitment>, pub presence_ticket: Option<WalletConsumerTicketFixture>, pub session_auth: Option<WalletConsumerSecretFixture> }`).
//!     - Consumer sample sum and regression envelope: `WalletConsumerSample` (`Clone`, `Debug`, `PartialEq`, `Eq`; `AdmittedBoundaryCase(Box<WalletConsumerAdmittedCase>)`, `ExpectedValueRefusal(Box<WalletConsumerRefusalCase>)`) and `WalletConsumerRegressionCase` (`Clone`, `Debug`, `PartialEq`, `Eq`; `{ pub check: WalletConsumerContractCheck, pub execution_context: WalletExecutionContext, pub sample: WalletConsumerSample }`).
//!     - Slot and return structs: `WalletConsumerContractDeps` (`Clone`, `Debug`, `Send + Sync + 'static`; `{ pub call_deps: WalletCallDeps }`), `WalletConsumerContractParams` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; `{ pub identifier: WalletIdentifier, pub proptest_cases: u32, pub seed: [u8; 32] }`), `WalletConsumerContractPayload` (`Clone`, `Debug`, `PartialEq`, `Eq`; `{ pub regression_cases: Vec<WalletConsumerRegressionCase> }`), and `WalletConsumerContractSuccessReturn` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; `{ pub cases_verified: u32 }`).
//!     - Compact uniquely owned thread-safe error `WalletConsumerContractError` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`):
//!       `InvalidProptestCaseCount { min_cases: u32, max_cases: u32, actual_cases: u32 }`, `UnregisteredTargetMember { identifier: WalletIdentifier }`, `DeclarationKeyMismatch { key: WalletIdentifier, declared_member: WalletIdentifier }`, `FixtureConstructionFailed { check: WalletConsumerContractCheck, reason: String }`, `AcceptedBoundOrFormRefused { check: WalletConsumerContractCheck, disposition: WalletDisposition, failed_capability: WalletFailedCapability }`, `UnacceptedOrMalformedSucceeded { check: WalletConsumerContractCheck, operation: WalletOperationKind }`, `UnexpectedRefusalDisposition { check: WalletConsumerContractCheck, actual_disposition: WalletDisposition }`, `UnconsumedPresenceTicketLostOrAltered { check: WalletConsumerContractCheck, expected_form: SingleUseFormDescriptor, actual_form: Option<SingleUseFormDescriptor> }`, and `CaseCounterOverflow`.
//!   - Owned-object `<Type>Overrides` (`#[derive(Default)]`) and `build_<type>` builders plus standalone function mocks in `mock.rs` (with zero stateless `IWalletPort` stub in `mock.rs` because the stateful `IWalletPort` substitute and port-contract runner live in `wallet-port/port_substitute`, and zero enum builder on `WalletConsumerSample`):
//!     - Family-call builders and mock: handed-port `WalletRegisteredMemberOverrides` (`{ pub declaration: Option<WalletMemberDeclaration> }`) with `build_wallet_registered_member(port: WalletPortHandle, overrides: WalletRegisteredMemberOverrides) -> WalletRegisteredMember`, `WalletCallDepsOverrides` with `build_wallet_call_deps` (defaulting `members` to `BTreeMap::new()`), `WalletCallParamsOverrides` with `build_wallet_call_params` (defaulting `plan_params` via `build_wallet_stage_plan_params(Default::default())` and `identifier` to `plan_params.expected_session_form().wallet_identifier()`), `WalletCallPayloadOverrides` with `build_wallet_call_payload`, and `mock_call_wallet` (`WalletCallFn`).
//!     - Producer contract-runner builders and mock: `WalletProducerContractDepsOverrides`, `build_wallet_producer_contract_deps`, `WalletProducerContractParamsOverrides`, `build_wallet_producer_contract_params`, `WalletProducerRegressionCaseOverrides`, `build_wallet_producer_regression_case`, `WalletProducerContractPayloadOverrides`, `build_wallet_producer_contract_payload`, `WalletProducerContractSuccessReturnOverrides`, `build_wallet_producer_contract_success_return`, and `mock_run_wallet_producer_contract` (`WalletProducerContractFn`).
//!     - Consumer contract-runner builders and mock: `WalletConsumerTicketFixtureOverrides`, `build_wallet_consumer_ticket_fixture`, `WalletConsumerSecretFixtureOverrides`, `build_wallet_consumer_secret_fixture`, `WalletConsumerAdmittedCaseOverrides`, `build_wallet_consumer_admitted_case`, `WalletConsumerRefusalCaseOverrides`, `build_wallet_consumer_refusal_case`, `WalletConsumerRegressionCaseOverrides`, `build_wallet_consumer_regression_case`, `WalletConsumerContractDepsOverrides`, `build_wallet_consumer_contract_deps`, `WalletConsumerContractParamsOverrides`, `build_wallet_consumer_contract_params`, `WalletConsumerContractPayloadOverrides`, `build_wallet_consumer_contract_payload`, `WalletConsumerContractSuccessReturnOverrides`, `build_wallet_consumer_contract_success_return`, and `mock_run_wallet_consumer_contract` (`WalletConsumerContractFn`).
//!
//! Branches (canonical `Ord`, `ALL`, `BTreeSet` ordering, `name` spellings, and secret-free `Debug` metadata across `WalletCallParams`, `WalletRegisteredMember`, `WalletCallDeps`, and `#[cfg(any(test, feature = "test-support"))]` contract-runner identifiers and parameter structs):
//! - `BRANCH-CLOSED-SET-AND-PARAMS-ORDER`:
//!   Condition: `WalletCallParams` values are compared across `identifier` and `plan_params` differences and inserted into a `BTreeSet`, and under `#[cfg(any(test, feature = "test-support"))]` `WalletProducerContractCheck::ALL`, `WalletConsumerContractCheck::ALL`, `WalletProducerContractParams`, `WalletProducerContractSuccessReturn`, `WalletConsumerContractParams`, and `WalletConsumerContractSuccessReturn` are compared across adjacent pairs and single-field differences.
//!   Decision: derived `Ord` orders `WalletCallParams` deterministically by `(identifier, plan_params)` and ranks every `WalletProducerContractCheck` and `WalletConsumerContractCheck` variant in strictly ascending `ALL` order.
//!   Dependency: `Ord::cmp`.
//!   Outcome: `ALL` and `BTreeSet` iteration orders match identically in strictly ascending `Ord` order with deterministic record ordering.
//! - `BRANCH-CONTRACT-CHECK-SPELLING`:
//!   Condition: under `#[cfg(any(test, feature = "test-support"))]`, any closed variant of `WalletProducerContractCheck` or `WalletConsumerContractCheck` is queried via `name(self)`.
//!   Decision: exhaustive `match` maps each variant to its distinct static lowercase snake-case `&'static str` spelling.
//!   Dependency: none.
//!   Outcome: returns the variant's canonical `&'static str` spelling.
//! - `BRANCH-REGISTERED-MEMBER-DEBUG-METADATA`:
//!   Condition: `WalletRegisteredMember` or `WalletCallDeps` is formatted via `std::fmt::Debug`.
//!   Decision: renders `declaration` (and ordered `WalletIdentifier` keys in `WalletCallDeps`) via `std::fmt::Formatter::debug_struct` with a static placeholder for the opaque `Arc<dyn IWalletPort>` handle, exposing zero concrete or vendor adapter internals and zero secret bytes.
//!   Dependency: `WalletMemberDeclaration::fmt` from [`crate::declaration`] and `std::fmt::Formatter::debug_struct`.
//!   Outcome: writes deterministic secret-free `Debug` output and returns `std::fmt::Result`.
//!
//! Branches (`call_wallet`):
//! - `BRANCH-UNSELECTED-MEMBER`:
//!   Condition: `deps.members.get(&params.identifier)` returns `None`.
//!   Decision: refuses dispatch to an unconfigured `WalletIdentifier` ahead of form acceptance or port invocation and moves `input.presence_ticket` out of `WalletInvocationEnvelope::Fresh(input)` into the returned error.
//!   Dependency: `BTreeMap::get`, `WalletError::from_live_refusal` from [`crate::error`], and `tracing` instrumentation.
//!   Outcome: emits structured refusal event and returns `Err(WalletError)` (`RecoverableWalletDisposition::ValueRefusal`, `WalletFailedCapability::MemberDispatch`, `Some(params.identifier)`, `WalletRecoveryAction::SelectConfiguredMember`, `LiveWalletRefusalDetail::UnselectedIdentifier { identifier: params.identifier }`, `unconsumed_presence_ticket: input.presence_ticket`).
//! - `BRANCH-MEMBER-DECLARATION-KEY-MISMATCH`:
//!   Condition: `deps.members.get(&params.identifier)` returns `Some(registered)` where `registered.declaration.member_id() != params.identifier`.
//!   Decision: refuses dispatch to a miskeyed `WalletRegisteredMember` before form acceptance or port invocation so acceptance never evaluates against another member's declaration, preserving `input.presence_ticket` unconsumed by move.
//!   Dependency: `WalletMemberDeclaration::member_id` from [`crate::declaration`], `WalletError::from_live_refusal` from [`crate::error`], and `tracing` instrumentation.
//!   Outcome: emits structured refusal event and returns `Err(WalletError)` (`RecoverableWalletDisposition::ValueRefusal`, `WalletFailedCapability::MemberDispatch`, `Some(params.identifier)`, `WalletRecoveryAction::SelectConfiguredMember`, `LiveWalletRefusalDetail::DeclarationValidation { error: Box::new(WalletDeclarationError::DeclarationScopeMemberMismatch { declared_member: registered.declaration.member_id(), scope_member: params.identifier }) }`, `unconsumed_presence_ticket: input.presence_ticket`).
//! - `BRANCH-PRE-DISPATCH-SECRET-ISOLATION-REFUSED`:
//!   Condition: `registered.declaration.member_id() == params.identifier`, and either `input.validate_signing_only_isolation()` fails (refusing every `SecretCustodyClass::CustodyProtected` secret, every non-`VerificationSecret` `MemoryOnly` secret, every secret-backed `SingleUseWrapper`, and every non-`PresenceConfirmationNonce` public `SingleUseWrapper`) or `accept_wallet_forms` returns `ForbiddenSecretMaterialInWalletSlot`, `SecretSingleUseTicketForbidden`, `PresenceTicketPolicyUnsatisfied`, `PresenceTicketPayloadNotAcceptedByMember`, or `SessionAuthSecretDisallowedByPolicy`.
//!   Decision: enforces `IW-07` signing-only external wallet secret and single-use isolation ahead of receipt decoding or port invocation, mapping forbidden `SecretMaterialKind`s to `WalletSecretIsolationRefusal::ForbiddenSecretMaterial { material_kind, custody_class: material_kind.custody_class() }`, presence-ticket isolation or policy violations to `WalletSecretIsolationRefusal::InvalidPresenceTicket { policy: params.plan_params.presence_ticket_policy(), actual_form: input_forms.presence_ticket_form }`, and disallowed `VerificationSecret` transport tokens to `WalletSecretIsolationRefusal::UnexpectedTransportAuthToken { actual_form }`, while preserving `input.presence_ticket` unconsumed by move.
//!   Dependency: `WalletInput::{input_forms, validate_signing_only_isolation}` and `WalletStagePlanParams::presence_ticket_policy` from [`crate::declaration`], `accept_wallet_forms` from [`crate::acceptance`], `SecretMaterialKind::custody_class` from [`boundary_wrappers::secret_wrapper`], `WalletError::from_live_refusal` from [`crate::error`], and `tracing` instrumentation.
//!   Outcome: emits structured refusal event and returns `Err(WalletError)` (`RecoverableWalletDisposition::ValueRefusal`, `WalletFailedCapability::ReceiptAndIsolationGate`, `Some(params.identifier)`, `WalletRecoveryAction::CorrectRequestOrAccessScope`, `LiveWalletRefusalDetail::SecretIsolation { violation }`, `unconsumed_presence_ticket: input.presence_ticket`).
//! - `BRANCH-PRE-DISPATCH-ACCEPTANCE-REFUSED`:
//!   Condition: `registered.declaration.member_id() == params.identifier`, `input.validate_signing_only_isolation()` returns `Ok(_)`, and `accept_wallet_forms(&AcceptWalletFormsDeps, AcceptWalletFormsParams { declaration: registered.declaration.clone(), plan_params: params.plan_params.clone(), execution_scope: payload.execution_context.execution_idempotency_key().scope_kind() }, AcceptWalletFormsPayload { input_forms })` returns a non-secret-isolation `Err(refusal)`.
//!   Decision: exhaustive `match` over `WalletCompositionRefusal` maps `NamespaceUnsupportedByMember` to `LiveWalletRefusalDetail::NamespaceOrProtocol` (`WalletRecoveryAction::SelectConfiguredMember`, enforcing `BS32` `Eip1193` `Base`-only and `WalletConnect` `Base`/`Chain_PQ` `ct_signIntent` scoping), `OperationNotAcceptedByMember` to `ReceiptFormRefusal { refused_slot: WalletRefusedSlot::Operation { received: operation } }` (`SelectConfiguredMember`), and `InputOperationMismatch` to `ReceiptFormRefusal { refused_slot: WalletRefusedSlot::Operation { received: actual_operation } }` (`CorrectRequestOrAccessScope`).
//!   It maps `PlanSessionFormMemberMismatch` explicitly to `ReceiptFormRefusal { refused_slot: WalletRefusedSlot::Input { slot: WalletInputSlot::SessionBinding } }` (`SelectConfiguredMember`) and input-slot form mismatches (`refused_input_slot() == Some(slot)`) to `ReceiptFormRefusal { refused_slot: WalletRefusedSlot::Input { slot } }` (`CorrectRequestOrAccessScope`).
//!   The same exhaustive `match` maps `ChainOutsideMemberScope` and `AccountOutsideMemberScope` to `AccessScope` (`SwitchChainOrAccount`), `TargetContractOutsideMemberScope` and `ActionOutsideMemberScope` to `AccessScope` (`CorrectRequestOrAccessScope`), and `UnsupportedSigningScheme { scheme_id, .. }` to `SignerAuthority { action_kind, actual_scheme: scheme_id, pq_anchor_form: input_forms.pq_rotation_anchor_form, signer_commitment_form: input_forms.signer_commitment_form }` (`CorrectRequestOrAccessScope`, taking `action_kind` as the first `IntentActionKind` in `params.plan_params.allowed_actions()` in `Ord` order).
//!   It maps `ExecutionScopeUnsupported { actual_scope }`, `PlanCallBoundsExceedMemberCeiling { plan_bounds, member_bounds }`, and `MissingRequiredCrossSlotRelation { operation, missing_relation }` to `LiveWalletRefusalDetail::CompositionContract { violation }` carrying `WalletCompositionContractRefusal::UnsupportedExecutionScope { actual_scope }`, `CallBoundsExceedMemberCeiling { plan_bounds, member_bounds }`, and `MissingRequiredCrossSlotRelation { operation, missing_relation }` (`WalletRecoveryAction::CorrectRequestOrAccessScope`).
//!   It maps `MissingOutputInheritanceRule { operation, missing_rule }`, `UnknownRefusalKindName { unrecognized_name }`, and `UnknownRefusalKindWireCode { wire_code }` to `LiveWalletRefusalDetail::CompositionContract { violation }` carrying `WalletCompositionContractRefusal::MissingOutputInheritanceRule { operation, missing_rule }`, `UnknownAcceptanceRefusalKindName { unrecognized_name }`, and `UnknownAcceptanceRefusalKindWireCode { wire_code }` (`WalletRecoveryAction::CorrectRequestOrAccessScope`), preserving `input.presence_ticket` unconsumed by move across every arm.
//!   Dependency: `accept_wallet_forms` and `WalletCompositionRefusal::refused_input_slot` from [`crate::acceptance`], `ExecutionStageIdempotencyKey::scope_kind` from [`boundary_wrappers::idempotency_primitives`], `WalletError::from_live_refusal` and `WalletCompositionContractRefusal` from [`crate::error`], and `tracing` instrumentation.
//!   Outcome: emits structured refusal event and returns `Err(WalletError)` (`RecoverableWalletDisposition::ValueRefusal`, `WalletFailedCapability::ReceiptAndIsolationGate`, `Some(params.identifier)`, mapped `WalletRecoveryAction`, mapped `LiveWalletRefusalDetail`, `unconsumed_presence_ticket: input.presence_ticket`).
//! - `BRANCH-PORT-INVOKE-ERROR-PROPAGATED`:
//!   Condition: member lookup, declaration-key parity, `IW-07` secret isolation, and `accept_wallet_forms` pre-decode acceptance all succeed, and `registered.port.invoke(WalletPortParams { plan_params: params.plan_params }, WalletPortPayload { execution_context: payload.execution_context, envelope: WalletInvocationEnvelope::Fresh(input) }).await` returns `Err(wallet_error)`.
//!   Decision: awaits `IWalletPort::invoke` with zero lock guard or `RefCell` borrow held across `.await` and surfaces `wallet_error` completely unchanged, preserving its `WalletDisposition`, `WalletFailedCapability`, `member_id`, `WalletRecoveryAction`, opaque `MemberSource` or `WalletRefusalDetail`, and any unconsumed `SingleUseWrapper` `presence_ticket`.
//!   Dependency: `IWalletPort::invoke` from [`crate::port`] and `tracing` instrumentation.
//!   Outcome: emits structured error outcome event and returns `Err(wallet_error)` unchanged.
//! - `BRANCH-POST-PORT-OUTPUT-CONFORMANCE-REFUSED`:
//!   Condition: `registered.port.invoke(...).await` returns `Ok(output)`, and `output` violates the computed `expected_output_forms` or single-use commit-receipt contract: `output.operation != expected_output_forms.operation`, `output.verified_session.form_descriptor() != expected_output_forms.verified_session_form`, `output.verified_session.decode_receipt(...)` fails, `output.signed_intent` is `Some(_)` on `InspectActiveSession`, `output.signed_intent` is `None` or mismatches `expected_output_forms.emitted_signed_intent_form` or fails borrow-only `SignedIntentProduct::decode_receipt(...)` on `SignExplicitNonceIntent`, or `output.presence_commit_receipt` disagrees with `expected_presence_ticket_form.map(|form_descriptor| SingleUseCommitReceipt { form_descriptor, commit_mode: SingleUseCommitMode::OutputEmission })`.
//!   Decision: refuses non-conformant adapter output fail-closed before returning across the family boundary, classifying operation or unexpected-slot mismatches as `LiveWalletRefusalDetail::ReceiptFormRefusal`, missing or wrong-form signed intents as `LiveWalletRefusalDetail::EmittedSignedIntentForm`, receipt-decode failures as `LiveWalletRefusalDetail::DeclarationValidation`, and commit-receipt mismatches as `LiveWalletRefusalDetail::SecretIsolation` (`unconsumed_presence_ticket: None` because the inbound envelope was consumed by `IWalletPort::invoke`).
//!   Dependency: `WalletSessionBinding::{form_descriptor, decode_receipt}` from [`crate::declaration`], `SignedIntentProduct::{form_descriptor, decode_receipt}` from [`protocol_products::intent_and_voucher_forms`], `SingleUseCommitMode::OutputEmission` from [`boundary_wrappers::single_use_wrapper`], `WalletError::from_live_refusal` and `WalletFailedCapability::for_operation` from [`crate::error`], and `tracing` instrumentation.
//!   Outcome: emits structured refusal event and returns `Err(WalletError)` (`RecoverableWalletDisposition::ValueRefusal`, `WalletFailedCapability::for_operation(expected_output_forms.operation)`, `Some(params.identifier)`, `WalletRecoveryAction::InspectTransportOrReconcileKey`, mapped `LiveWalletRefusalDetail`, `unconsumed_presence_ticket: None`).
//! - `BRANCH-CALL-SUCCESS`:
//!   Condition: member lookup, declaration-key parity, `IW-07` secret isolation, and `accept_wallet_forms` pre-decode acceptance succeed, `registered.port.invoke(...).await` returns `Ok(output)`, and `output` satisfies `expected_output_forms`, `WalletSessionBinding::decode_receipt`, optional borrow-only `SignedIntentProduct::decode_receipt` (`Base` `EvmEip712` or `Chain_PQ` `PqNativeMlDsa87`, `BS32`), and `presence_commit_receipt` parity.
//!   Decision: leaves any emitted move-only `SignedIntentProduct` unconsumed inside `output` for downstream `submission-port` consumption.
//!   Dependency: `IWalletPort::invoke` from [`crate::port`], `WalletSessionBinding::decode_receipt` from [`crate::declaration`], `SignedIntentProduct::decode_receipt` from [`protocol_products::intent_and_voucher_forms`], and `tracing` instrumentation.
//!   Outcome: emits structured success outcome event and returns `Ok(output)` directly.
//!
//! Branches (`run_wallet_producer_contract`, `run_wallet_consumer_contract`, and contract-runner error `Display` and `std::error::Error::source` behind `#[cfg(any(test, feature = "test-support"))]`):
//! - `BRANCH-PRODUCER-CONTRACT-INVALID-PARAMS-OR-MEMBER`:
//!   Condition: `params.proptest_cases < MIN_WALLET_CONTRACT_PROPTEST_CASES` or `params.proptest_cases > MAX_WALLET_CONTRACT_PROPTEST_CASES`, `deps.call_deps.members.get(&params.identifier)` returns `None`, or `registered.declaration.member_id() != params.identifier`.
//!   Decision: refuses zero or oversized `proptest_cases`, unregistered target member, or miskeyed member declaration ahead of sample generation or `call_wallet` execution.
//!   Dependency: `BTreeMap::get` and `WalletMemberDeclaration::member_id` from [`crate::declaration`].
//!   Outcome: returns `Err(WalletProducerContractError::InvalidProptestCaseCount { .. })`, `Err(WalletProducerContractError::UnregisteredTargetMember { .. })`, or `Err(WalletProducerContractError::DeclarationKeyMismatch { .. })`.
//! - `BRANCH-PRODUCER-CONTRACT-PASS`:
//!   Condition: `params` and `deps.call_deps` are valid, and every persisted `WalletProducerRegressionCase` in `payload.regression_cases` (replayed in sequence ahead of seeded generation) and every deterministic seeded `proptest` sample across `params.proptest_cases` for all accepted `WalletOperationKind`, `WalletSessionFormDescriptor`, `WalletSigningRequestFormDescriptor`, `HandshakeKeyCommitmentFormDescriptor`, `PqKeyCommitmentFormDescriptor`, `PresenceConfirmationNonce`, and `VerificationSecret` combinations succeeds through `call_wallet`, passes `WalletSessionBinding::decode_receipt` and optional `SignedIntentProduct::decode_receipt`, preserves every unsigned `WalletSigningRequestView` field and `SignedIntentView::encode_unsigned_frame()` byte-for-byte unchanged (`IW-07`, `BS32`), and emits matching `SingleUseCommitMode::OutputEmission` receipts.
//!   Decision: materializes deterministic `proptest` samples synchronously ahead of `.await` points so the returned future remains `Send`, replays regression fixtures ahead of seeded cases, and counts verified cases via `u32::checked_add`.
//!   Dependency: `call_wallet`, `arb_wallet_session_binding_for_form` and `arb_wallet_signing_request_for_form` from [`crate::declaration`], `arb_handshake_key_commitment_for_form` and `arb_pq_key_commitment_for_form` from [`protocol_products::key_commitment`], `SignedIntentProduct::decode_receipt` and `SignedIntentView::encode_unsigned_frame` from [`protocol_products::intent_and_voucher_forms`], and `u32::checked_add`.
//!   Outcome: returns `Ok(WalletProducerContractSuccessReturn { cases_verified })`.
//! - `BRANCH-PRODUCER-CONTRACT-VIOLATION`:
//!   Condition: a persisted regression case or seeded producer sample fails fixture generation, returns `Err(WalletError)` from `call_wallet`, mismatches `expected_output_forms`, fails `WalletSessionBinding::decode_receipt` or `SignedIntentProduct::decode_receipt`, alters any unsigned intent field, mismatches `presence_commit_receipt`, or overflows `u32::checked_add`.
//!   Decision: halts immediately on the failing case and returns the specific `WalletProducerContractError` variant naming the failed `WalletProducerContractCheck`.
//!   Dependency: `call_wallet`, `WalletSessionBinding::decode_receipt` from [`crate::declaration`], `SignedIntentProduct::decode_receipt` from [`protocol_products::intent_and_voucher_forms`], and `u32::checked_add`.
//!   Outcome: returns `Err(WalletProducerContractError)`.
//! - `BRANCH-CONSUMER-CONTRACT-INVALID-PARAMS-OR-MEMBER`:
//!   Condition: `params.proptest_cases < MIN_WALLET_CONTRACT_PROPTEST_CASES` or `params.proptest_cases > MAX_WALLET_CONTRACT_PROPTEST_CASES`, `deps.call_deps.members.get(&params.identifier)` returns `None`, or `registered.declaration.member_id() != params.identifier`.
//!   Decision: refuses zero or oversized `proptest_cases`, unregistered target member, or miskeyed member declaration ahead of consumer contract execution.
//!   Dependency: `BTreeMap::get` and `WalletMemberDeclaration::member_id` from [`crate::declaration`].
//!   Outcome: returns `Err(WalletConsumerContractError::InvalidProptestCaseCount { .. })`, `Err(WalletConsumerContractError::UnregisteredTargetMember { .. })`, or `Err(WalletConsumerContractError::DeclarationKeyMismatch { .. })`.
//! - `BRANCH-CONSUMER-CONTRACT-PASS`:
//!   Condition: `params` and `deps.call_deps` are valid, and across all persisted `WalletConsumerRegressionCase` fixtures (replayed in sequence ahead of seeded generation) and deterministic seeded cases: every accepted form combination and declared bound extreme succeeds through `call_wallet`, while every unaccepted closed descriptor variant (including `WalletConnectChainPqSignIntent` on `Eip1193` per `BS32` and all forbidden secret and secret-backed single-use forms per `IW-07`) fails with `WalletDisposition::ValueRefusal`.
//!   Inputs and plan parameters just outside declared bounds (`WalletCallBounds` ceilings, out-of-scope chains, accounts, target contracts, and actions, cross-slot chain/account mismatches, and non-`ML-DSA-87` `Chain_PQ` or rotation schemes) together with malformed `WalletSessionBinding`, `WalletSigningRequest`, `HandshakeKeyCommitment`, and `PqKeyCommitment` encodings under accepted form descriptors also fail with `WalletDisposition::ValueRefusal` while returning any inbound `SingleUseWrapper` `presence_ticket` unconsumed and byte-identical by move (`WalletError::into_unconsumed_presence_ticket`).
//!   Decision: materializes deterministic seeded valid, unaccepted-descriptor, out-of-bounds, and malformed-encoding samples synchronously ahead of `.await` points and verifies acceptance, `ValueRefusal` disposition, and constant-time single-use ticket recovery across every case with `u32::checked_add` case counting.
//!   Dependency: `call_wallet`, `arb_malformed_wallet_session_binding_for_form` and `arb_malformed_wallet_signing_request_for_form` from [`crate::declaration`], `arb_malformed_handshake_key_commitment` and `arb_malformed_pq_key_commitment` from [`protocol_products::key_commitment`], `WalletError::{disposition, into_unconsumed_presence_ticket}` from [`crate::error`], `SingleUseWrapper` test equality from [`boundary_wrappers::single_use_wrapper`], and `u32::checked_add`.
//!   Outcome: returns `Ok(WalletConsumerContractSuccessReturn { cases_verified })`.
//! - `BRANCH-CONSUMER-CONTRACT-VIOLATION`:
//!   Condition: a persisted regression case or seeded consumer sample fails fixture construction, refuses an accepted form or declared bound extreme, accepts an unaccepted descriptor variant, out-of-bounds value, or malformed encoding, returns a non-`ValueRefusal` disposition on a refusal case, loses or alters an unconsumed `SingleUseWrapper` `presence_ticket`, or overflows `u32::checked_add`.
//!   Decision: halts immediately on the failing case and returns the specific `WalletConsumerContractError` variant naming the failed `WalletConsumerContractCheck`.
//!   Dependency: `call_wallet`, `WalletError::{disposition, into_unconsumed_presence_ticket}` from [`crate::error`], and `u32::checked_add`.
//!   Outcome: returns `Err(WalletConsumerContractError)`.
//! - `BRANCH-CONTRACT-ERROR-DISPLAY-AND-SOURCE`:
//!   Condition: any `WalletProducerContractError` or `WalletConsumerContractError` variant is formatted via `std::fmt::Display` or inspected via `std::error::Error::source`.
//!   Decision: exhaustive `match` formats secret-free diagnostic text from `<ClosedSet>::name` spellings, `WalletIdentifier::name`, and form descriptors alone, and delegates `std::error::Error::source` exclusively on `VerifiedSessionConformanceFailed` (`Some(error.as_ref())`) and `SignedIntentConformanceFailed` (`Some(error.as_ref())`) while returning `None` on all local variants.
//!   Dependency: `WalletProducerContractCheck::name`, `WalletConsumerContractCheck::name`, `WalletIdentifier::name` and `WalletDeclarationError` from [`crate::declaration`], `WalletDisposition::name` and `WalletFailedCapability::name` from [`crate::error`], and `IntentAndVoucherFormsError` from [`protocol_products::intent_and_voucher_forms`].
//!   Outcome: writes secret-free `Display` output and returns the exact `Option<&(dyn std::error::Error + 'static)>`.

#[cfg(any(test, feature = "test-support"))]
mod contract_consumer;
#[cfg(any(test, feature = "test-support"))]
mod contract_consumer_admitted;
#[cfg(any(test, feature = "test-support"))]
mod contract_consumer_bounds;
#[cfg(any(test, feature = "test-support"))]
mod contract_consumer_cases;
#[cfg(any(test, feature = "test-support"))]
mod contract_consumer_malformed;
#[cfg(any(test, feature = "test-support"))]
mod contract_fixtures;
#[cfg(any(test, feature = "test-support"))]
mod contract_producer;
#[cfg(any(test, feature = "test-support"))]
mod contract_types;
mod dispatch;
mod dispatch_checks;
mod interface;
#[cfg(any(test, feature = "test-support"))]
mod interface_contract;
#[cfg(any(test, feature = "test-support"))]
mod mock;
#[cfg(any(test, feature = "test-support"))]
mod mock_contract;
mod telemetry;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_call_acceptance_refusals;
#[cfg(test)]
mod test_call_dispatch;
#[cfg(test)]
mod test_call_pre_dispatch;
#[cfg(test)]
mod test_call_scope_refusals;
#[cfg(test)]
mod test_consumer_contract;
#[cfg(test)]
mod test_contract_runners;
#[cfg(test)]
mod test_fixtures;
#[cfg(test)]
mod test_harness;
#[cfg(test)]
mod test_telemetry;
#[cfg(test)]
mod test_telemetry_refusal_summary;

#[cfg(any(test, feature = "test-support"))]
pub use self::contract_consumer::run_wallet_consumer_contract;
#[cfg(any(test, feature = "test-support"))]
pub use self::contract_producer::run_wallet_producer_contract;
pub use self::dispatch::call_wallet;
pub use self::interface::{
    WalletCallDeps, WalletCallFn, WalletCallFuture, WalletCallParams, WalletCallPayload,
    WalletCallReturn, WalletMemberMap, WalletPortHandle, WalletRegisteredMember,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::interface_contract::{
    MAX_WALLET_CONTRACT_PROPTEST_CASES, MIN_WALLET_CONTRACT_PROPTEST_CASES,
    WalletConsumerAdmittedCase, WalletConsumerContractCheck, WalletConsumerContractDeps,
    WalletConsumerContractError, WalletConsumerContractFn, WalletConsumerContractFuture,
    WalletConsumerContractParams, WalletConsumerContractPayload, WalletConsumerContractReturn,
    WalletConsumerContractSuccessReturn, WalletConsumerRefusalCase, WalletConsumerRegressionCase,
    WalletConsumerSample, WalletConsumerSecretFixture, WalletConsumerTicketFixture,
    WalletProducerContractCheck, WalletProducerContractDeps, WalletProducerContractError,
    WalletProducerContractFn, WalletProducerContractFuture, WalletProducerContractParams,
    WalletProducerContractPayload, WalletProducerContractReturn,
    WalletProducerContractSuccessReturn, WalletProducerRegressionCase,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock::{
    WalletCallDepsOverrides, WalletCallParamsOverrides, WalletCallPayloadOverrides,
    WalletConsumerAdmittedCaseOverrides, WalletConsumerContractDepsOverrides,
    WalletConsumerContractParamsOverrides, WalletConsumerContractPayloadOverrides,
    WalletConsumerContractSuccessReturnOverrides, WalletConsumerRefusalCaseOverrides,
    WalletConsumerRegressionCaseOverrides, WalletConsumerSecretFixtureOverrides,
    WalletConsumerTicketFixtureOverrides, WalletProducerContractDepsOverrides,
    WalletProducerContractParamsOverrides, WalletProducerContractPayloadOverrides,
    WalletProducerContractSuccessReturnOverrides, WalletProducerRegressionCaseOverrides,
    WalletRegisteredMemberOverrides, build_wallet_call_deps, build_wallet_call_params,
    build_wallet_call_payload, build_wallet_consumer_admitted_case,
    build_wallet_consumer_contract_deps, build_wallet_consumer_contract_params,
    build_wallet_consumer_contract_payload, build_wallet_consumer_contract_success_return,
    build_wallet_consumer_refusal_case, build_wallet_consumer_regression_case,
    build_wallet_consumer_secret_fixture, build_wallet_consumer_ticket_fixture,
    build_wallet_producer_contract_deps, build_wallet_producer_contract_params,
    build_wallet_producer_contract_payload, build_wallet_producer_contract_success_return,
    build_wallet_producer_regression_case, build_wallet_registered_member, mock_call_wallet,
    mock_run_wallet_consumer_contract, mock_run_wallet_producer_contract,
};
