//! Sponsored explicit-`IntentNonce` `Send`-future `ISubmissionPort` process-boundary adapter for `adapter-submission-paymaster` (`SubmissionIdentifier::Paymaster`, `SubmissionFundingMode::Sponsored`) across Stage-1 `Base` `ERC-4337` and Stage-2 `Chain_PQ` `LC07` with zero separate `bundler` family (`RO-01@v3`), refusing nonzero paid intents and `IntentActionKind::Lock` (`RO-02@v2`), enforcing `LC-10` checked-arithmetic liability ceilings, explicit monotonic `IntentNonce` deduplication (`X33@v3`), and private `0-RTT`-rejecting `XA-11@v2` `rustls` TLS 1.3 transport.
//!
//! Cross-references [`crate::settings`], [`crate::declaration`], [`crate::error`], [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`boundary_wrappers::idempotency_primitives`], [`canonical_codec::field_frame`], [`canonical_codec::evm_abi`], [`protocol_products::deployment_identity`], [`protocol_products::key_commitment`], and [`protocol_products::intent_and_voucher_forms`].
//! Also cross-references [`clock_port::declaration`], [`clock_port::error`], [`clock_port::port`], [`clock_port::call`], [`idempotency_store_port::declaration`], [`idempotency_store_port::error`], [`idempotency_store_port::port`], [`idempotency_store_port::call`], [`signature_port::declaration`], [`signature_port::error`], [`signature_port::port`], [`signature_port::call`], [`chain_forms_port::declaration`], [`chain_forms_port::error`], [`chain_forms_port::port`], [`chain_forms_port::call`], [`chain_port::ledger_views`], [`chain_port::declaration`], [`chain_port::error`], [`chain_port::port`], [`chain_port::call`], [`submission_port::declaration`], [`submission_port::error`], [`submission_port::port`], [`submission_port::acceptance`], and [`submission_port::call`].
//!
//! This entry adapter folder of `adapter-submission-paymaster` depends strictly inward on its sibling folders, Ring 1 shared products and fixed canonical codecs, its owning `submission-port` family, and its five declared inner-call family ports (`clock-port`, `idempotency-store-port`, `signature-port`, `chain-forms-port`, and `chain-port`), carrying zero production edges to sibling concretes or adapters and zero vendor HTTP or TLS crate types on its public surface.
//! Every outbound paymaster/bundler exchange runs over a private `0-RTT`-rejecting `XA-11@v2` `rustls` TLS 1.3 client bound to `PaymasterSubmissionSettings` from [`crate::settings`], holds zero lock guard or borrowed cell across `.await`, preserves cancel safety, recovers unconsumed move-only `SignedIntentProduct` inputs by move on every `ValueRefusal` and `PreEffectFailure`, and reports secret-free direct `tracing` spans and structured outcome events with zero measured durations or timers (`RO-04`, `RO-05`).
//!
//! Requirements:
//! - `LC-10`
//! - `LC-13@v3`
//! - `LC07@v3`
//! - `RO-01@v3`
//! - `RO-02@v2`
//! - `XA-03@v3`
//! - `XA-04`
//! - `XA-11@v2`
//! - `X33@v3`
//! - `CR-03@v4`
//! - `CR-09@v4`
//! - `RO-04`
//! - `RO-05`
//!
//! Architectural surface and owned types (zero production `Default` implementations, zero HTTP or TLS vendor handles on the public surface, zero `Arc`/`Rc` in errors, zero `unsafe`, zero `as` conversions, and zero shared prefix or suffix across any closed enum's variants):
//! - Adapter collaborator bundle, construction parameters, return alias, and adapter class:
//!   - `PaymasterSubmissionAdapterDeps` (`Send + Sync`, custom metadata-only `std::fmt::Debug` delegating to each inner `*CallDeps`'s secret-free `Debug`):
//!     Holds only the five declared inner-call family dependency tables wired by the composition root (or `[dev-dependencies]` test target): `pub clock: CallClockDeps` from [`clock_port::call`], `pub idempotency_store: IdempotencyStoreCallDeps` from [`idempotency_store_port::call`], `pub signature: SignatureCallDeps` from [`signature_port::call`], `pub chain_forms: ChainFormsCallDeps` from [`chain_forms_port::call`], and `pub chain: ChainCallDeps` from [`chain_port::call`].
//!   - `PaymasterSubmissionAdapterParams` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Send + Sync + 'static`):
//!     - `pub settings: PaymasterSubmissionSettings` (validated pre-fold configuration from [`crate::settings`]).
//!     - `pub finality_mode: SubmissionFinalityMode` (from [`submission_port::declaration`]; `Compensable` or `Resumable`, refusing `Terminal`).
//!     - `pub clock_identifier: ClockIdentifier` and `pub clock_authority_scope: ClockAuthorityScope` (from [`clock_port::declaration`]).
//!     - `pub idempotency_store_identifier: IdempotencyStoreIdentifier` and `pub idempotency_store_plan_params: IdempotencyStorePlanParams` (from [`idempotency_store_port::declaration`]).
//!     - `pub signature_identifiers: BTreeMap<SignatureSchemeId, SignatureIdentifier>` (from [`protocol_products::key_commitment`] and [`signature_port::declaration`], mapping admitted sponsor and intent signature schemes to bound `signature-port` members).
//!     - `pub chain_forms_identifiers: BTreeMap<Caip2ChainNamespace, ChainFormsIdentifier>` (from [`protocol_products::intent_and_voucher_forms`] and [`chain_forms_port::declaration`], mapping `Eip155` to `Evm` and `ChainPq` to `Pq`).
//!     - `pub chain_identifiers: BTreeMap<Caip2ChainNamespace, ChainIdentifier>` and `pub chain_endpoint_ordinal: ChainEndpointOrdinal` (from [`chain_port::ledger_views`] and [`chain_port::call`], mapping `Eip155` to `Base` and `ChainPq` to `ChainPq`).
//!   - `PaymasterSubmissionAdapterConstructorReturn = Result<PaymasterSubmissionAdapter, PaymasterSubmissionError>` (over [`crate::error`]).
//!   - `PaymasterSubmissionAdapter` (`Send + Sync`, custom secret-free `std::fmt::Debug` rendering `declaration` and endpoint host/port alone without exposing private HTTP/`rustls` client handles or interior state):
//!     - Constructed exclusively via `PaymasterSubmissionAdapter::try_new(deps: PaymasterSubmissionAdapterDeps, params: PaymasterSubmissionAdapterParams) -> PaymasterSubmissionAdapterConstructorReturn`, validating static member capabilities through `declare_paymaster_submission_member` from [`crate::declaration`], verifying inner-family identifier coverage across all configured `CAIP-2` namespaces, and initializing the private `0-RTT`-rejecting `XA-11@v2` `rustls` TLS 1.3 client.
//!     - Exposes `pub const fn declaration(&self) -> &SubmissionMemberDeclaration` and `pub const fn settings(&self) -> &PaymasterSubmissionSettings`, and implements `ISubmissionPort` from [`submission_port::port`] (`fn invoke<'a>(&'a self, params: SubmissionPortParams, payload: SubmissionPortPayload) -> SubmissionPortFuture<'a>`).
//!     - Rationale for private synchronized `LC-10` liability and `X33@v3` explicit-`IntentNonce` ledger state: tracks per-identity-window, global-window, and per-identity intent counts under checked arithmetic alongside monotonic explicit `IntentNonce` floors inside O(1) synchronous critical sections dropped strictly before every `.await` point, preventing lock-held awaits while enforcing `LC-10` ceilings and `X33@v3` replay protection ahead of outbound sponsorship broadcast.
//! - Untrusted paymaster/bundler wire-response framing and boundary decoder (strictly data-only, zero leaked vendor HTTP or TLS types):
//!   - `PaymasterWireResponseKind` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, `Display`; `SubmitAccepted`, `ReceiptConfirmed`, `ReceiptPending`, `ReceiptAbsent`, `ObservedRefusal`, `ProvisionalCompensated`, `ProvisionalFinalized`), declaring `ALL` in strictly ascending derived `Ord` order and total lowercase snake-case `const fn name(self) -> &'static str`.
//!   - `PaymasterWireResponseParams` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`; `pub operation: SubmissionOperationKind`, `pub expected_chain_namespace: Caip2ChainNamespace`, `pub max_wire_response_bytes: usize`).
//!   - `PaymasterWireResponse` (`Clone`, `Debug`, `PartialEq`, `Eq`, keeping validated `kind`, optional non-zero `tx_or_operation_id: Option<[u8; BYTES64_IDENTIFIER_BYTES]>`, optional `settlement_tier: Option<SettlementTierIdentifier>`, optional `sponsorship_units_consumed: Option<u64>`, and optional `observed_settlement: Option<ObservedServiceSettlement>` from [`boundary_wrappers::idempotency_primitives`] in private fields with read-only accessors).
//!   - `DecodePaymasterWireResponseDeps` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, fieldless because wire-response framing validation is pure boundary decoding), `PaymasterWireResponseDecodeReturn = Result<PaymasterWireResponse, PaymasterSubmissionError>`, and `DecodePaymasterWireResponseFn = fn(&DecodePaymasterWireResponseDeps, PaymasterWireResponseParams, &[u8]) -> PaymasterWireResponseDecodeReturn`.
//!   - Standalone four-slot boundary decoder `pub fn decode_paymaster_wire_response(deps: &DecodePaymasterWireResponseDeps, params: PaymasterWireResponseParams, raw_bytes: &[u8]) -> PaymasterWireResponseDecodeReturn`: enforces `1..=params.max_wire_response_bytes` (`<= MAX_WIRE_RESPONSE_BYTES` from [`crate::settings`]) ahead of JSON parsing, validates `Base` `ERC-4337` and `Chain_PQ` `LC07` response envelopes and canonical `field_frame` / `evm_abi` fields from [`canonical_codec::field_frame`] and [`canonical_codec::evm_abi`], refuses all-zero `tx_or_operation_id`, unknown statuses, or HTTP error frames via `PaymasterSubmissionErrorKind::WireTransport`, and emits zero raw response bytes in errors.
//! - Direct `tracing` instrumentation contract (`RO-04`, `RO-05`, `XA-04`):
//!   - Every `ISubmissionPort::invoke` runs inside a direct `tracing` span (`"adapter_submission_paymaster.invoke"`) carrying `member_identifier = "paymaster"`, `operation_kind`, `funding_mode = "sponsored"`, `chain_namespace`, `idempotency_scope`, and `has_fencing_token`, with child spans wrapping each inner family call (`clock-port`, `idempotency-store-port`, `signature-port`, `chain-forms-port`, `chain-port`) and outbound `XA-11@v2` TLS 1.3 exchange.
//!   - Every outcome emits a structured secret-free `tracing` event carrying `outcome` (`"receipt"`, `"pending"`, `"absent"`, `"observed_refusal"`, or `"error"`), plus `disposition`, `recovery_action`, `failure_category`, and closed refusal/fault identifiers on error, never emitting raw secret bytes, signature bytes, or intent payload bytes.
//!   - Every elapsed `call_deadline_millis`, retry backoff attempt (`max_retry_attempts`, `initial_backoff_millis`, `max_backoff_millis`), reached `LC-10` liability bound (`max_sponsor_units_per_intent`, `max_sponsor_units_per_identity_window`, `max_global_sponsor_units_per_window`, `max_sponsored_intents_per_identity_window`), and lapsed lease emits a structured `tracing` event naming its governing `PaymasterSettingKey::name`.
//!   - Measures, stores, and reports zero durations or timers (zero `Instant::now()`, `.elapsed()`, `duration_millis`, `duration_micros`, or telemetry-only `MonotonicSample`); verified in `#[cfg(test)]` exclusively via `telemetry-capture/capture` (`[dev-dependencies]`, `features = ["test-support"]`, zero local `tracing::Subscriber`, `set_global_default`, `set_default`, `with_default`, or `rebuild_interest_cache`).
//! - Behind `#[cfg(any(test, feature = "test-support"))]`:
//!   - Owned-object `<Type>Overrides` (`#[derive(Default)]`) and `build_<type>` builders for `PaymasterSubmissionAdapterDeps` (taking handed inner `*CallDeps` ahead of `overrides`), `PaymasterSubmissionAdapterParams`, `DecodePaymasterWireResponseDeps`, `PaymasterWireResponseParams`, `PaymasterWireResponse`, and `PaymasterAdapterFuzzRegressionCase`.
//!   - Standalone function mock `mock_decode_paymaster_wire_response` (`DecodePaymasterWireResponseFn`).
//!   - Named `proptest` strategy alias `PaymasterWireResponseBytesStrategy = BoxedStrategy<Vec<u8>>`, shrinking malformed wire-response generator `arb_malformed_paymaster_wire_response_bytes`, and persisted fuzz regression corpus `paymaster_adapter_fuzz_regression_cases()`.
//!   - Coverage-guided fuzz target `fuzz/fuzz_targets/adapter.rs` in `packages/adapter-submission-paymaster/fuzz` exercising `decode_paymaster_wire_response` strictly over the public and `test-support` surface, seeded from `arb_malformed_paymaster_wire_response_bytes`, with reduced failing inputs persisted as `PaymasterAdapterFuzzRegressionCase` fixtures replayed by the unit tests.
//!   - In `#[cfg(test)]`, executes `run_submission_producer_contract` and `run_submission_consumer_contract` from [`submission_port::call`] against `PaymasterSubmissionAdapter` wired with real inner in-process concretes (`concrete-signature-{ml-dsa-87,secp256k1,p256}`, `concrete-chain-forms-{evm,pq}`) and stateful `test-support` `port_substitute`s (`clock-port`, `idempotency-store-port`, `chain-port`), alongside `telemetry-capture/capture` instrumentation assertions.
//!
//! Branches (`PaymasterWireResponseKind` `ALL`, `Ord`, `name`, `Display`):
//! - `BRANCH-WIRE-RESPONSE-KIND-ORDER-AND-SPELLING`: Condition: `PaymasterWireResponseKind::ALL` is inspected across adjacent pairs and `BTreeSet` insertion, or any variant is queried via `name(self)` or formatted via `Display::fmt`.
//!   Decision: derived `Ord` ranks all seven variants in strictly ascending `ALL` order, exhaustive `match` maps each variant to its distinct lowercase snake-case `&'static str` spelling, and `Display::fmt` writes `self.name()`.
//!   Dependency: `Ord::cmp` and `std::fmt::Formatter::write_str`.
//!   Outcome: `ALL` and `BTreeSet` orders match identically and `name`/`Display` emit the exact canonical spelling.
//!
//! Branches (`PaymasterSubmissionAdapter::try_new`):
//! - `BRANCH-ADAPTER-NEW-DECLARATION-OR-WIRING-REFUSED`: Condition: `declare_paymaster_submission_member` from [`crate::declaration`] returns `Err(decl_err)` (including `SubmissionFinalityMode::Terminal`), or `params.chain_forms_identifiers`, `params.chain_identifiers`, or `params.signature_identifiers` omits a required `Caip2ChainNamespace` or `SignatureSchemeId` admitted by `params.settings` (including `SignatureSchemeId::MlDsa87` whenever `ChainPq` is admitted).
//!   Decision: fails closed before constructing any transport client, wrapping `PaymasterDeclarationError` unchanged in `PaymasterSubmissionErrorKind::Declaration` or classifying missing namespace/scheme wiring as `PaymasterSubmissionErrorKind::SponsorshipPolicy { fault: ChainNamespaceUnsupported, .. }` under `SubmissionDisposition::ValueRefusal` and `ValueRefusalRecoveryAction::CorrectInputAndRetry`.
//!   Dependency: `declare_paymaster_submission_member` from [`crate::declaration`] and `PaymasterSubmissionError::from_typed` from [`crate::error`].
//!   Outcome: returns `Err(PaymasterSubmissionError)` (`ValueRefusal`, `unconsumed_signed_intent: None`).
//! - `BRANCH-ADAPTER-NEW-TLS-INIT-REFUSED`: Condition: declaration and inner-family identifier coverage succeed, and configuring the private `0-RTT`-rejecting `XA-11@v2` `rustls` TLS 1.3 client against `params.settings.tls_profile()` and `params.settings.endpoint_url()` fails.
//!   Decision: confines `rustls` configuration errors privately into `PaymasterSubmissionErrorKind::TlsChannelRejected { expected_profile_form: params.settings.tls_profile().form_descriptor(), zero_rtt_detected: false }` under `SubmissionDisposition::PreEffectFailure` and `PreEffectRecoveryAction::InspectMemberDiagnostics`.
//!   Dependency: private `rustls` TLS 1.3 builder and `PaymasterSubmissionError::from_typed` from [`crate::error`].
//!   Outcome: returns `Err(PaymasterSubmissionError)` (`PreEffectFailure`, `TlsChannelRejected`, `unconsumed_signed_intent: None`).
//! - `BRANCH-ADAPTER-NEW-VALID`: Condition: `declare_paymaster_submission_member`, inner-family namespace/scheme coverage checks, and private `0-RTT`-rejecting `XA-11@v2` `rustls` TLS 1.3 client initialization all succeed.
//!   Decision: stores validated `SubmissionMemberDeclaration`, `PaymasterSubmissionSettings`, inner-call `PaymasterSubmissionAdapterDeps`, private `XA-11@v2` TLS 1.3 client, and empty synchronized `LC-10` liability / `X33@v3` explicit-`IntentNonce` state.
//!   Dependency: `declare_paymaster_submission_member` from [`crate::declaration`].
//!   Outcome: returns `Ok(PaymasterSubmissionAdapter)`.
//!
//! Branches (`decode_paymaster_wire_response`):
//! - `BRANCH-WIRE-DECODE-EMPTY-OR-OVER-LIMIT`: Condition: `raw_bytes.is_empty()` or `raw_bytes.len() > params.max_wire_response_bytes` (or `params.max_wire_response_bytes > MAX_WIRE_RESPONSE_BYTES`).
//!   Decision: enforces bounded pre-parse byte ceilings ahead of JSON deserialization without leaking raw response bytes (`XA-04`, `LC-13@v3`).
//!   Dependency: `PaymasterSubmissionError::from_typed` from [`crate::error`].
//!   Outcome: returns `Err(PaymasterSubmissionError)` (`PreEffectFailure`, `WireTransport { fault: MalformedWireFrame | ResponseExceedsByteLimit, http_status: None, response_bytes: Some(raw_bytes.len()) }`).
//! - `BRANCH-WIRE-DECODE-MALFORMED-OR-HTTP-REJECTED`: Condition: `raw_bytes` fits within `params.max_wire_response_bytes`, and JSON parsing, object/status-field narrowing, HTTP status validation, `canonical-codec` (`field_frame` / `evm_abi`) frame decoding, non-zero `BYTES64_IDENTIFIER_BYTES` `tx_or_operation_id` validation, `LC-10` `sponsorship_units_consumed <= MAX_SPONSOR_UNITS` validation, or `ObservedServiceSettlement` narrowing fails.
//!   Decision: fails closed on untrusted wire data with secret-free closed `PaymasterWireFaultKind::{MalformedWireFrame, HttpStatusRejected}` metadata (`CR-09@v4`, `XA-04`).
//!   Dependency: `serde_json::from_slice`, [`canonical_codec::field_frame`], [`canonical_codec::evm_abi`], `ObservedServiceSettlement` from [`boundary_wrappers::idempotency_primitives`], and `PaymasterSubmissionError::from_typed` from [`crate::error`].
//!   Outcome: returns `Err(PaymasterSubmissionError)` (`PreEffectFailure` or `ValueRefusal`, `WireTransport { fault: MalformedWireFrame | HttpStatusRejected, .. }`).
//! - `BRANCH-WIRE-DECODE-VALID`: Condition: `raw_bytes` fits within `params.max_wire_response_bytes` and decodes cleanly into a valid `PaymasterWireResponseKind` and operation-aligned payload for `params.operation` and `params.expected_chain_namespace`.
//!   Decision: constructs validated `PaymasterWireResponse` carrying zero vendor HTTP or TLS handles.
//!   Dependency: `serde_json::from_slice`, [`canonical_codec::field_frame`], and [`canonical_codec::evm_abi`].
//!   Outcome: returns `Ok(PaymasterWireResponse)`.
//!
//! Branches (`ISubmissionPort::invoke` on `PaymasterSubmissionAdapter`):
//! - `BRANCH-INVOKE-ACCEPTANCE-OR-POLICY-REFUSED`: Condition: inside the `"adapter_submission_paymaster.invoke"` span, `admit_submission_composition` from [`submission_port::acceptance`] or `self.declaration.admits_tls_profile(&tls_profile)` refuses `params.plan_params` or input slot descriptors (including `RO-02@v2` nonzero paid or `IntentActionKind::Lock`, `XA-11@v2` `0-RTT` or mismatched `TlsProfileDescriptorFormDescriptor`, `X33@v3` non-`IntentCounter` replay mode, or unsupported chain namespace, operation, or confirmation tier), or `target_chain_id` is absent from `self.settings.admitted_chain_ids()`.
//!   Decision: refuses ahead of product byte decoding or custody, emits a secret-free structured error event (`RO-04`, `RO-05`), and preserves any move-only `SignedIntentProduct` intact by move inside `PaymasterSubmissionError::into_submission_error` (`ValueRefusal`).
//!   Dependency: `admit_submission_composition` from [`submission_port::acceptance`], `SubmissionMemberDeclaration::admits_tls_profile` from [`submission_port::declaration`], and `PaymasterSubmissionError::{from_typed, into_submission_error}` from [`crate::error`].
//!   Outcome: resolves to `Err(SubmissionError)` (`SubmissionDisposition::ValueRefusal`, opaque `PaymasterSubmissionError` recoverable via `downcast_member_source`, carrying `Some(signed_intent)` on `Fresh` and `None` on `ResumeByKey`).
//! - `BRANCH-INVOKE-RECEIPT-DECODE-OR-CRYPTO-REFUSED`: Condition: pre-decode acceptance passes, and `SignedIntentProduct::decode_receipt`, `TlsProfileDescriptor::decode_receipt`, `SponsorshipEnvelope::decode_receipt`, or `QuotaAllowance::decode_receipt` fails; or `call_chain_forms` ([`chain_forms_port::call`]) fails transcript extraction (`CR-09@v4`); or `call_signature` ([`signature_port::call`]) refuses intent or sponsor signature verification (`CR-03@v4`, `LC07@v3`); or `read_clock` ([`clock_port::call`]) shows an expired signed intent, sponsorship envelope, or quota allowance.
//!   Decision: wraps callee `ChainFormsError`, `SignatureError`, or `ClockError` unchanged via `PaymasterSubmissionError::{from_chain_forms_error, from_signature_error, from_clock_error}` (or `SponsorshipPolicy` / `TlsChannelRejected` on decode refusal), emits a secret-free structured error event (`RO-04`, `RO-05`), and lifts into `SubmissionError` with move-only `SignedIntentProduct` intact (`XA-04`).
//!   Dependency: `SignedIntentProduct::decode_receipt`, `TlsProfileDescriptor::decode_receipt`, `SponsorshipEnvelope::decode_receipt`, `QuotaAllowance::decode_receipt`, `call_chain_forms`, `call_signature`, `read_clock`, and `PaymasterSubmissionError` lifts from [`crate::error`].
//!   Outcome: resolves to `Err(SubmissionError)` (`ValueRefusal` or `PreEffectFailure`, preserving inner family error in `Error::source()` chain and returning `Some(signed_intent)` intact by move on `Fresh`).
//! - `BRANCH-INVOKE-LIABILITY-QUOTA-OR-NONCE-REPLAY-REFUSED`: Condition: `Fresh(SubmissionFreshInput)` passes receipt decoding, transcript/signature verification, and freshness checks, and either `LC-10` checked-arithmetic liability accounting exceeds `max_sponsor_units_per_intent`, `max_sponsor_units_per_identity_window`, `max_global_sponsor_units_per_window`, or `max_sponsored_intents_per_identity_window`, or `QuotaAllowance::{admits_action, checked_debit}` refuses the action or spend (`LC07@v3`), or `SubmissionDeduplicationKey::from_signed_intent_view` (`X33@v3`) detects a replayed or regressed explicit `IntentNonce` (against local monotonic state or `call_chain` account state from [`chain_port::call`]).
//!   Decision: emits a structured bound-reached event naming the governing `PaymasterSettingKey::name` (`RO-05`) plus a secret-free error event (`RO-04`), releases the synchronous interior lock before returning, and constructs `PaymasterSubmissionError` (`PaymasterSponsorshipPolicyFault::{SponsorBudgetExceeded, QuotaAllowanceExhausted, IntentNonceReplayed}`, `ValueRefusal`) carrying `Some(signed_intent)` intact by move (`XA-04`).
//!   Dependency: `SubmissionDeduplicationKey::from_signed_intent_view`, `QuotaAllowance::{admits_action, checked_debit}`, `call_chain` from [`chain_port::call`], and `PaymasterSubmissionError::{from_typed, into_submission_error}` from [`crate::error`].
//!   Outcome: resolves to `Err(SubmissionError)` (`ValueRefusal`, opaque `PaymasterSubmissionError`, `Some(signed_intent)` recovered intact by move).
//! - `BRANCH-INVOKE-IDEMPOTENCY-CUSTODY-OR-REPLAY`: Condition: `Fresh` or `ResumeByKey` invokes `call_idempotency_store` from [`idempotency_store_port::call`] (`XA-03@v3`) and the store either returns a pre-custody failure (`PreEffectFailure`, `LiveLeaseConflict`, or `KeyPayloadMismatch`), returns a previously settled positive `SubmissionReceipt`, or returns a previously settled `ReplayedFailure` (`ObservedSettlementOutcome`).
//!   Decision: on pre-custody error, wraps `IdempotencyStoreError` unchanged via `PaymasterSubmissionError::from_idempotency_store_error` carrying `Some(signed_intent)` on `Fresh` (emitting a lapsed-lease or error event naming governing settings); on settled positive replay, emits `"receipt"` event and returns `Ok(SubmissionOutput::Receipt(receipt))`; on `ReplayedFailure`, emits error event and returns `SubmissionError::from_typed_refusal` (`SettledPostEffectFailure`, `ReplayedFailure`, zero single-use wrapper).
//!   Dependency: `call_idempotency_store` from [`idempotency_store_port::call`], `PaymasterSubmissionError::from_idempotency_store_error` from [`crate::error`], and `SubmissionError::from_typed_refusal` from [`submission_port::error`].
//!   Outcome: resolves to `Ok(SubmissionOutput::Receipt(receipt))` on settled positive replay, or `Err(SubmissionError)` preserving `IdempotencyStoreError` and pre-effect `SignedIntentProduct` move recovery on pre-custody failure, or `SettledPostEffectFailure` `ReplayedFailure` with `None` single-use wrapper.
//! - `BRANCH-INVOKE-SUBMIT-FRESH-SUCCESS`: Condition: `SubmitIntent` with `Fresh(SubmissionFreshInput)` passes acceptance, receipt decode, `call_chain_forms`, `call_signature`, `read_clock`, `LC-10` liability and `LC07@v3` quota checks, and acquires `idempotency-store-port` lease custody (committing `SignedIntentProduct` into durable custody); outbound `Base` `ERC-4337` or `Chain_PQ` `LC07` sponsorship request over the private `0-RTT`-rejecting `XA-11@v2` `rustls` TLS 1.3 client (retrying transient pre-broadcast failures via `wait_clock_retry` from [`clock_port::call`] within `PaymasterRetryBackoffPolicy` and emitting retry events naming governing settings) receives a valid `PaymasterWireResponse` via `decode_paymaster_wire_response` and settles `SubmissionReceipt` (`ProvisionalReservation`) in `idempotency-store-port`.
//!   Decision: encodes canonical request frames via [`canonical_codec::field_frame`] / [`canonical_codec::evm_abi`], commits `LC-10` liability accounting and monotonic `X33@v3` explicit-`IntentNonce` floor outside any `.await`, settles the `SubmissionReceipt` in `idempotency-store-port`, and emits a structured secret-free `"receipt"` event (`RO-04`, `RO-05`).
//!   Dependency: `call_idempotency_store`, `read_clock`, `wait_clock_retry`, `decode_paymaster_wire_response`, private `XA-11@v2` `rustls` TLS 1.3 client, and `SubmissionReceipt::try_new` from [`submission_port::declaration`].
//!   Outcome: resolves to `Ok(SubmissionOutput::Receipt(receipt))` passing `SubmissionReceipt::decode_receipt` for `SubmissionReceiptFormDescriptor::ProvisionalReservation`.
//! - `BRANCH-INVOKE-SUBMIT-TRANSPORT-OR-AMBIGUOUS-FAILURE`: Condition: during `SubmitIntent`, outbound `0-RTT`-rejecting `XA-11@v2` `rustls` TLS 1.3 transport fails before broadcast (`ConnectionRefused`, `TlsHandshakeFailed`, `ZeroRttAttempted`, `HttpStatusRejected`, or `ResponseExceedsByteLimit` after retries exhaust `max_retry_attempts` or `call_deadline_millis`), or times out / disconnects after broadcast (`RequestTimedOut`, `AmbiguousBroadcastOutcome`).
//!   Decision: emits structured retry/deadline events naming `call_deadline_millis` / `max_retry_attempts` / `initial_backoff_millis` / `max_backoff_millis` plus a secret-free error event (`RO-04`, `RO-05`), rolls back uncommitted `LC-10` reservation on pre-broadcast failure, and returns `PaymasterSubmissionError` (`PreEffectFailure` with `Some(signed_intent)` only if pre-custody, or `AmbiguousInFlightFailure` with `ReconcileInFlightSubmission` and `unconsumed_signed_intent: None` once in flight) lifted via `into_submission_error`.
//!   Dependency: private `XA-11@v2` `rustls` TLS 1.3 client, `wait_clock_retry` from [`clock_port::call`], and `PaymasterSubmissionError::{from_typed, into_submission_error}` from [`crate::error`].
//!   Outcome: resolves to `Err(SubmissionError)` (`PreEffectFailure` or `AmbiguousInFlightFailure`, opaque `PaymasterSubmissionError` recoverable via `downcast_member_source`).
//! - `BRANCH-INVOKE-RESUME-QUERY-RECEIPT`: Condition: `QueryReceipt` with `ResumeByKey(SubmissionKeyedRequest)` passes acceptance and `TlsProfileDescriptor::decode_receipt`.
//!   Decision: queries the paymaster/bundler endpoint over `XA-11@v2` TLS 1.3 and/or `call_chain` ([`chain_port::call`]) using `deduplication_key` (`X33@v3`) and `read_clock` ([`clock_port::call`]) for `observed_at_unix_millis`, decodes the wire response via `decode_paymaster_wire_response`, maps the objective service observation onto `SubmissionOutput::{Receipt, Pending, Absent, ObservedRefusal}` (preserving any `ChainError`, `ClockError`, or `WireTransport` failure inside `PaymasterSubmissionError`), and emits the matching structured outcome event (`RO-04`, `RO-05`).
//!   Dependency: `read_clock`, `call_chain`, private `XA-11@v2` `rustls` TLS 1.3 client, `decode_paymaster_wire_response`, and `SubmissionReceipt::try_new`.
//!   Outcome: resolves to `Ok(SubmissionOutput::{Receipt, Pending, Absent, ObservedRefusal})` or `Err(SubmissionError)` (`unconsumed_signed_intent: None`).
//! - `BRANCH-INVOKE-RESUME-PROVISIONAL-OR-CUSTODY`: Condition: `CompensateProvisional`, `FinalizeProvisional`, or `SubmitIntent` with `ResumeByKey(SubmissionKeyedRequest)` runs on a `Compensable` adapter and passes acceptance and `TlsProfileDescriptor::decode_receipt`.
//!   Decision: resumes lease-fenced custody via `call_idempotency_store` (`XA-03@v3`), executes idempotent provisional compensation (releasing reserved `LC-10` liability units synchronously outside `.await`) or finalization over `XA-11@v2` TLS 1.3 with bounded `wait_clock_retry` retries, settles the `ProvisionalReservation` receipt (`Compensated` or `Finalized`) in `idempotency-store-port`, and emits structured outcome events (`RO-04`, `RO-05`).
//!   Dependency: `call_idempotency_store`, `read_clock`, `wait_clock_retry`, private `XA-11@v2` `rustls` TLS 1.3 client, `decode_paymaster_wire_response`, and `SubmissionReceipt::try_new`.
//!   Outcome: resolves to `Ok(SubmissionOutput::Receipt(receipt))` or `Err(SubmissionError)` (`PreEffectFailure`, `SettledPostEffectFailure`, or `AmbiguousInFlightFailure`, `unconsumed_signed_intent: None`).
#![cfg_attr(
    test,
    doc = "",
    doc = " Also cross-references [`telemetry_capture::capture`] for `#[cfg(test)]` telemetry assertions via `telemetry-capture` (`[dev-dependencies]`, `features = [\"test-support\"]`)."
)]

mod chain_calls;
mod custody;
mod inner_calls;
mod interface;
mod invoke;
mod invoke_fresh;
mod invoke_fresh_validation;
mod invoke_helpers;
mod invoke_resume;
mod ledger;
#[cfg(any(test, feature = "test-support"))]
mod mock;
mod signature_calls;
mod telemetry;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_contracts;
#[cfg(test)]
mod test_invoke;
#[cfg(test)]
mod test_invoke_custody_and_resume;
#[cfg(test)]
mod test_invoke_inner_refusals;
#[cfg(test)]
mod test_invoke_resume;
#[cfg(test)]
mod test_pq_chain_forms;
#[cfg(test)]
mod test_wire_and_new;
mod tls_transport;
mod wire_decode;
mod wire_decode_helpers;

pub use interface::*;
#[cfg(any(test, feature = "test-support"))]
pub use mock::*;
pub use wire_decode::decode_paymaster_wire_response;
