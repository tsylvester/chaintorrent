//! Thread-safe uniquely owned, pointer-sized `BaseChainError` over [`crate::settings`], [`crate::service_declaration`], [`clock_port::declaration`], [`clock_port::error`], [`hashing_port::error`], [`signature_port::error`], [`envelope_port::error`], [`proof_port::error`], [`chain_port::ledger_views`], [`chain_port::declaration`], and [`chain_port::error`].
//!
//! This public node folder of `adapter-chain-base` sits directly above [`crate::settings`] and [`crate::service_declaration`] with zero sibling transport, ABI, archive, adapter, or vendor library dependencies.
//! It confines JSON-RPC, EVM ABI, archive-recovery, and `0-RTT`-rejecting `XA-11@v2` TLS 1.3 transport facts behind owned, thread-safe, secret-free adapter error types without leaking any vendor or runtime handles across the package boundary, while carrying inner family-port errors unchanged for lossless `std::error::Error::source` traversal and preserving unconsumed single-use inputs on pre-effect refusals (`XA-04`, `XA-10@v3`, `XA-11@v2`).
//! Keeping `BaseChainError` strictly separate from pre-fold `BaseSettingsRefusal` ([`crate::settings`]) and pre-fold `ServiceDeclarationRefusal` ([`crate::service_declaration`], [`chain_port::error`]) — with zero `From` conversions in either direction — guarantees pre-fold configuration and capability-probe refusals never alias post-admission runtime failures (`XA-04`).
//!
//! Requirements:
//! - `XA-04`
//! - `XA-10@v3`
//! - `XA-11@v2`
//!
//! Architectural surface and owned types (zero production `Default` implementations; zero `Arc` or `Rc`; zero raw secrets or vendor error handles; zero shared variant prefix or suffix across any closed enum):
//! - Reused upstream types (never redeclared locally):
//!   - `BaseEndpointRole` from [`crate::settings`] and `BaseCapabilityCheckKind` from [`crate::service_declaration`];
//!   - `ClockOperationKind` from [`clock_port::declaration`] and `ClockError` / `ClockDisposition` from [`clock_port::error`];
//!   - `HashingError` / `HashingDisposition` from [`hashing_port::error`], `SignatureError` / `SignatureDisposition` from [`signature_port::error`], `EnvelopeError` / `EnvelopeDisposition` from [`envelope_port::error`], and `DeliveryProofError` / `DeliveryProofDisposition` from [`proof_port::error`];
//!   - `ChainIdentifier` and `ChainReadObservationContext` from [`chain_port::ledger_views`], `ChainOperation` from [`chain_port::declaration`], and `ChainDisposition`, `ChainPreEffectDisposition`, `ChainPostEffectDisposition`, `ChainReceiptSlot`, `ChainRecoveredSingleUseInput`, `ChainValidErrorParams`, `ChainValidFailureEnvelope`, and `ChainError` from [`chain_port::error`].
//! - Closed-set identifiers (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`), each declaring `ALL` in strictly ascending derived `Ord` and distinct nonzero `wire_code` (`1_u8..=N_u8`; `0_u8` reserved and refused so zero-initialized or scrubbed memory never aliases a valid variant), total lowercase snake-case `const fn name(self) -> &'static str`, `const fn wire_code(self) -> u8`, boundary text admission `try_from_name(name: &str) -> <Identifier>AdmissionReturn` (delegated by `TryFrom<&str>`), and boundary wire-code admission `try_from_wire_code(wire_code: u8) -> <Identifier>AdmissionReturn` (delegated by `TryFrom<u8>`, where `<Identifier>AdmissionReturn = Result<Self, BaseErrorDomainAdmissionError>`):
//!   - `BaseErrorDomain` (`BaseErrorDomainAdmissionReturn`; `Domain` `"domain"` at `1_u8`, `FailureKind` `"failure_kind"` at `2_u8`, `TlsRefusalReason` `"tls_refusal_reason"` at `3_u8`, `RpcTransportReason` `"rpc_transport_reason"` at `4_u8`, `AbiDecodeReason` `"abi_decode_reason"` at `5_u8`, `ArchiveRecoveryReason` `"archive_recovery_reason"` at `6_u8`; `ALL: [Self; 6]`) typing unknown-spelling and unknown-wire-code refusals without storing closed-set domain names as text, paired with `BaseErrorDomainAdmissionError` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`; `UnknownName { domain: BaseErrorDomain }`, `UnrecognizedWireCode { domain: BaseErrorDomain, wire_code: u8 }`, `InvalidHttpStatusCode { status_code: u16 }`).
//!   - `BaseChainErrorKind` (`BaseChainErrorKindAdmissionReturn`; `TlsHandshakeRefused` `"tls_handshake_refused"` at `1_u8`, `RpcTransportFailed` `"rpc_transport_failed"` at `2_u8`, `AbiDecodeRefused` `"abi_decode_refused"` at `3_u8`, `ArchiveRecoveryRefused` `"archive_recovery_refused"` at `4_u8`, `AccessScopeOrReceiptRefused` `"access_scope_or_receipt_refused"` at `5_u8`, `RuntimeCapabilityDrift` `"runtime_capability_drift"` at `6_u8`, `InnerClock` `"inner_clock"` at `7_u8`, `InnerHashing` `"inner_hashing"` at `8_u8`, `InnerSignature` `"inner_signature"` at `9_u8`, `InnerEnvelope` `"inner_envelope"` at `10_u8`, `InnerDeliveryProof` `"inner_delivery_proof"` at `11_u8`, `InnerChain` `"inner_chain"` at `12_u8`; `ALL: [Self; 12]`) classifying every `BaseChainErrorDetail` arm as a copyable closed identifier for structured diagnostics without parsing `Display` output.
//!   - `BaseTlsRefusalReason` (`BaseTlsRefusalReasonAdmissionReturn`; `ZeroRttEarlyDataOffered` `"zero_rtt_early_data_offered"` at `1_u8`, `ClassicalOnlyGroupNegotiated` `"classical_only_group_negotiated"` at `2_u8`, `Fips203EncapsulationKeyInvalid` `"fips203_encapsulation_key_invalid"` at `3_u8`, `PeerAuthenticationRejected` `"peer_authentication_rejected"` at `4_u8`, `HandshakeProtocolViolation` `"handshake_protocol_violation"` at `5_u8`; `ALL: [Self; 5]`) classifying `XA-11@v2` TLS 1.3 handshake and `0-RTT` policy refusals.
//!   - `BaseRpcTransportReason` (`BaseRpcTransportReasonAdmissionReturn`; `ConnectionRefused` `"connection_refused"` at `1_u8`, `CallDeadlineExpired` `"call_deadline_expired"` at `2_u8`, `RetryBudgetExhausted` `"retry_budget_exhausted"` at `3_u8`, `HttpStatusRejected` `"http_status_rejected"` at `4_u8`, `JsonRpcProtocolError` `"json_rpc_protocol_error"` at `5_u8`, `ResponsePayloadOversized` `"response_payload_oversized"` at `6_u8`; `ALL: [Self; 6]`) classifying JSON-RPC transport, HTTP status, deadline, and `XA-10@v3` retry-exhaustion failures.
//!   - `BaseAbiDecodeReason` (`BaseAbiDecodeReasonAdmissionReturn`; `MalformedAbiPayload` `"malformed_abi_payload"` at `1_u8`, `UnexpectedSelectorOrTuple` `"unexpected_selector_or_tuple"` at `2_u8`, `PairingPrecompileEncodingInvalid` `"pairing_precompile_encoding_invalid"` at `3_u8`, `OutOfRangeWordValue` `"out_of_range_word_value"` at `4_u8`; `ALL: [Self; 4]`) classifying EVM ABI and pairing-precompile encode/decode refusals.
//!   - `BaseArchiveRecoveryReason` (`BaseArchiveRecoveryReasonAdmissionReturn`; `EnvelopeEventMissing` `"envelope_event_missing"` at `1_u8`, `CalldataFrameCorrupted` `"calldata_frame_corrupted"` at `2_u8`, `RotationSelfSignatureRejected` `"rotation_self_signature_rejected"` at `3_u8`, `FreezeSnapshotStateInconsistent` `"freeze_snapshot_state_inconsistent"` at `4_u8`; `ALL: [Self; 4]`) classifying archive `E_n` calldata/event recovery, `ML-DSA-87` rotation calldata, and `B_freeze` export refusals.
//! - Validated HTTP status witness `BaseHttpStatusCode` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; private `status_code: u16`, constructed exclusively via `BaseHttpStatusCode::try_new(status_code: u16) -> BaseHttpStatusCodeReturn` where `BaseHttpStatusCodeReturn = Result<Self, BaseErrorDomainAdmissionError>`, admitting strictly `100_u16..=599_u16` and exposing `const fn as_u16(self) -> u16`).
//!   Rationale: validating HTTP status codes into a witness makes impossible codes (`0`, `< 100`, `>= 600`) unrepresentable inside `BaseChainErrorDetail::RpcTransport` so `BaseChainError::new` stays total and infallible on every error path.
//! - Closed adapter failure detail `BaseChainErrorDetail` (move-only `!Clone`, `!Copy`, `Debug`, `PartialEq`, `Eq`, `Send + Sync + 'static`, zero `Arc` or `Rc`, zero raw secret bytes, exposing `pub fn kind(&self) -> BaseChainErrorKind`):
//!   - Local adapter variants: `TlsHandshake { endpoint_role: BaseEndpointRole, reason: BaseTlsRefusalReason }` (`XA-11@v2`), `RpcTransport { endpoint_role: BaseEndpointRole, reason: BaseRpcTransportReason, attempts_made: u8, http_status_code: Option<BaseHttpStatusCode>, json_rpc_code: Option<i64> }` (`XA-10@v3`), `AbiDecode { reason: BaseAbiDecodeReason, payload_byte_length: usize }`, `ArchiveRecovery { reason: BaseArchiveRecoveryReason }`, `AccessScopeOrReceipt { slot: Option<ChainReceiptSlot> }`, and `CapabilityDrift { check: BaseCapabilityCheckKind }`.
//!   - Inner family-port variants carrying each inner family error unchanged: `Clock { operation: ClockOperationKind, source: ClockError }` (over [`clock_port::declaration`] and [`clock_port::error`]), `Hashing(HashingError)` (over [`hashing_port::error`]), `Signature(SignatureError)` (over [`signature_port::error`]), `Envelope(EnvelopeError)` (over [`envelope_port::error`]), `DeliveryProof(DeliveryProofError)` (over [`proof_port::error`]), and `Chain(Box<ChainError>)` (over [`chain_port::error`], boxed to bound enum variant stack delta).
//! - Pointer-sized uniquely owned member error `BaseChainError` (move-only `!Clone`, `!Copy`, `Debug`, `Display`, `PartialEq`, `Eq`, `std::error::Error`, `Send + Sync + 'static`, zero `Arc` or `Rc`, zero raw secret bytes, zero `From` conversion to or from `BaseSettingsRefusal` or `ServiceDeclarationRefusal`):
//!   - Stores private `inner: Box<BaseChainErrorInner>` (holding `operation: ChainOperation` and `detail: BaseChainErrorDetail`) so `std::mem::size_of::<BaseChainError>() == std::mem::size_of::<usize>()`.
//!     Rationale: boxing the multi-port payload behind a uniquely owned `Box` keeps `Result<T, BaseChainError>` pointer-sized across `rpc_transport`, `abi_bindings`, `archive_decoder`, and `adapter` without silencing `clippy::result_large_err`, while preserving unique ownership, `Send + Sync + 'static`, and lossless `Error::source` downcasting.
//!   - Constructed exclusively via total infallible `BaseChainError::new(params: BaseChainErrorConstructorParams) -> Self` over `BaseChainErrorConstructorParams { pub operation: ChainOperation, pub detail: BaseChainErrorDetail }`.
//!   - Exposes `pub fn operation(&self) -> ChainOperation`, `pub fn kind(&self) -> BaseChainErrorKind`, `pub fn detail(&self) -> &BaseChainErrorDetail`, `pub fn recommended_chain_disposition(&self) -> ChainDisposition` (mapping `TlsHandshake` and `RpcTransport` to `PreEffectFailure`, local `AbiDecode`/`ArchiveRecovery`/`AccessScopeOrReceipt`/`CapabilityDrift` to `ValueRefusal`, and inner family-port errors 1-to-1 from their own dispositions), and consuming `pub fn into_detail(self) -> BaseChainErrorDetail` (so callers can recover unconsumed single-use inputs carried by inner family errors).
//!   - Maps into `ChainError` over [`chain_port::error`] and [`chain_port::ledger_views`] via `ChainError::from_valid` with `ChainIdentifier::Base` and `Box::new(self)` as opaque member source (`XA-04`):
//!     - Total infallible `pub fn into_chain_error(self, params: BaseIntoChainErrorParams) -> ChainError` over `BaseIntoChainErrorParams { pub observation_context: Option<ChainReadObservationContext> }` (wrapping `PreEffectMember` with `recovered_input: None` on `ValueRefusal` and `PreEffectFailure`, and `PostEffectMember` on `SettledPostEffectFailure` and `AmbiguousInFlightFailure`).
//!     - Recovery-preserving `pub fn into_chain_error_with_recovered_input(self, params: BaseIntoChainErrorWithRecoveryParams) -> BaseIntoChainErrorWithRecoveryReturn` (`Result<ChainError, BaseSingleUseRecoveryDisallowedError>`) over `BaseIntoChainErrorWithRecoveryParams { pub observation_context: Option<ChainReadObservationContext>, pub recovered_input: ChainRecoveredSingleUseInput }`, admitting `ValueRefusal` and `PreEffectFailure` into `ChainValidFailureEnvelope::PreEffectMember` with `Some(params.recovered_input)`.
//!       On `SettledPostEffectFailure` or `AmbiguousInFlightFailure`, it fails closed via move-only `BaseSingleUseRecoveryDisallowedError` (`Debug`, `Display`, `PartialEq`, `Eq`, `std::error::Error`, `Send + Sync + 'static`; private `disposition: ChainDisposition`, `error: BaseChainError`, `recovered_input: ChainRecoveredSingleUseInput`), exposing `pub fn disposition(&self) -> ChainDisposition`, `pub fn error(&self) -> &BaseChainError`, `pub fn recovered_input(&self) -> &ChainRecoveredSingleUseInput`, `pub fn into_parts(self) -> BaseSingleUseRecoveryDisallowedParts` (`BaseSingleUseRecoveryDisallowedParts { pub disposition: ChainDisposition, pub error: BaseChainError, pub recovered_input: ChainRecoveredSingleUseInput }`), and `std::error::Error::source` returning `Some(&self.error)`.
//!   - Implements secret-free `Debug` and `Display` rendering only canonical `name()` spellings, numeric metadata, and delegated inner-error `Display`, unconditional `PartialEq` and `Eq` over `(operation, detail)`, and lossless `std::error::Error::source` returning `Some(source)` for `Clock`, `Hashing`, `Signature`, `Envelope`, `DeliveryProof`, and `Chain`, and `None` for local adapter variants.
//! - Behind `#[cfg(any(test, feature = "test-support"))]`:
//!   - `#[derive(Default)]` `*Overrides` structs and `build_*` builders for `BaseHttpStatusCode` (`BaseHttpStatusCodeOverrides`, `build_base_http_status_code`), `BaseChainErrorConstructorParams` (`BaseChainErrorConstructorParamsOverrides`, `build_base_chain_error_constructor_params`), `BaseChainError` (`build_base_chain_error`), `BaseIntoChainErrorParams` (`BaseIntoChainErrorParamsOverrides`, `build_base_into_chain_error_params`), `BaseIntoChainErrorWithRecoveryParams` (`BaseIntoChainErrorWithRecoveryParamsOverrides`, `build_base_into_chain_error_with_recovery_params`), `BaseSingleUseRecoveryDisallowedParts` (`BaseSingleUseRecoveryDisallowedPartsOverrides`, `build_base_single_use_recovery_disallowed_parts`), and `BaseSingleUseRecoveryDisallowedError` (`build_base_single_use_recovery_disallowed_error`).
//!   - Inner-cause fixture builders composing upstream `test-support` builders from [`clock_port::error`], [`hashing_port::error`], [`signature_port::error`], [`envelope_port::error`], [`proof_port::error`], and [`chain_port::error`]: `build_base_clock_chain_error`, `build_base_hashing_chain_error`, `build_base_signature_chain_error`, `build_base_envelope_chain_error`, `build_base_delivery_proof_chain_error`, and `build_base_inner_chain_error`.
//!
//! Branches (closed-set identifier `name`, `wire_code`, `try_from_name`, `TryFrom<&str>`, `try_from_wire_code`, `TryFrom<u8>`, and canonical `Ord` / `ALL` ordering across `BaseErrorDomain`, `BaseChainErrorKind`, `BaseTlsRefusalReason`, `BaseRpcTransportReason`, `BaseAbiDecodeReason`, and `BaseArchiveRecoveryReason`):
//! - `BRANCH-CLOSED-SET-ORDER`: Condition: closed-set members across every owned closed-set enum's `ALL` slice are compared under `PartialOrd` / `Ord` and collected into `BTreeSet`. Decision: derived `Ord` orders every closed set strictly in ascending declaration and `wire_code` order with zero hand-written `Ord` implementations. Dependency: `Ord::cmp` and each identifier's `wire_code`. Outcome: every `ALL` slice and `wire_code` sequence is strictly ascending, and `BTreeSet` iteration reproduces `ALL`.
//! - `BRANCH-IDENTIFIER-SPELLING-AND-WIRE-CODE`: Condition: any closed variant of `BaseErrorDomain`, `BaseChainErrorKind`, `BaseTlsRefusalReason`, `BaseRpcTransportReason`, `BaseAbiDecodeReason`, or `BaseArchiveRecoveryReason` is queried via `name(self)` or `wire_code(self)`. Decision: exhaustive `match` with zero wildcard arms maps each variant to its distinct canonical lowercase snake-case `&'static str` spelling and distinct nonzero `u8` wire code in `1_u8..=N_u8` (`0_u8` reserved outside `ALL`). Dependency: none. Outcome: returns the exact static spelling or nonzero `u8` wire code.
//! - `BRANCH-IDENTIFIER-ADMIT-KNOWN-NAME`: Condition: boundary text `name: &str` matches a canonical spelling in the target identifier's `ALL` slice. Decision: exhaustive `match` maps `name` to its unique typed identifier variant. Dependency: none. Outcome: returns `Ok(variant)` (delegated by `TryFrom<&str>`).
//! - `BRANCH-IDENTIFIER-REFUSE-UNKNOWN-NAME`: Condition: boundary text `name: &str` matches no canonical spelling in the target identifier's `ALL` slice (including empty, uppercase, padded, or unknown spellings). Decision: fails closed at the text intake boundary with the target `BaseErrorDomain` without retaining untrusted text. Dependency: none. Outcome: returns `Err(BaseErrorDomainAdmissionError::UnknownName { domain })`.
//! - `BRANCH-IDENTIFIER-ADMIT-KNOWN-WIRE-CODE`: Condition: `wire_code: u8` matches a declared nonzero code in `1_u8..=N_u8` for the target closed set. Decision: exhaustive `match` maps `wire_code` to its owning variant. Dependency: none. Outcome: returns `Ok(variant)` (delegated by `TryFrom<u8>`).
//! - `BRANCH-IDENTIFIER-REFUSE-UNKNOWN-WIRE-CODE`: Condition: `wire_code == 0_u8` or `wire_code > N_u8` for the target closed set. Decision: fails closed on reserved zero or out-of-range wire code. Dependency: none. Outcome: returns `Err(BaseErrorDomainAdmissionError::UnrecognizedWireCode { domain, wire_code })`.
//!
//! Branches (`BaseHttpStatusCode::try_new` and `BaseHttpStatusCode::as_u16`):
//! - `BRANCH-HTTP-STATUS-CODE-OUT-OF-RANGE`: Condition: `status_code < 100_u16` or `status_code > 599_u16` (including `0_u16`). Decision: refuses non-HTTP status codes fail-closed ahead of `BaseChainErrorDetail::RpcTransport` construction (`XA-10@v3`). Dependency: none. Outcome: returns `Err(BaseErrorDomainAdmissionError::InvalidHttpStatusCode { status_code })`.
//! - `BRANCH-HTTP-STATUS-CODE-VALID`: Condition: `status_code` lies within `100_u16..=599_u16`, or `as_u16(self)` is called on a validated `BaseHttpStatusCode`. Decision: encapsulates `status_code` in private field and reads it back by copy. Dependency: none. Outcome: returns `Ok(BaseHttpStatusCode)` on `try_new` or the validated `u16` on `as_u16`.
//!
//! Branches (`BaseChainErrorDetail::kind`, `BaseChainError::new`, `operation`, `kind`, `detail`, `recommended_chain_disposition`, and `into_detail`):
//! - `BRANCH-ERROR-NEW-AND-ACCESSORS`: Condition: `BaseChainError::new(params)` receives `BaseChainErrorConstructorParams { operation, detail }`, or `operation(&self)`, `kind(&self)`, `detail(&self)`, `BaseChainErrorDetail::kind(&self)`, or consuming `into_detail(self)` is called. Decision: boxes `(operation, detail)` into uniquely owned `Box<BaseChainErrorInner>` so `size_of::<BaseChainError>() == size_of::<usize>()`, projects `BaseChainErrorKind` exhaustively with zero wildcard arms, and unboxes `detail` by move on `into_detail`. Dependency: `Box::new` and `BaseChainErrorDetail::kind`. Outcome: returns pointer-sized `BaseChainError`, exact `ChainOperation`, `BaseChainErrorKind`, `&BaseChainErrorDetail`, or moved `BaseChainErrorDetail`.
//! - `BRANCH-DISPOSITION-LOCAL-ADAPTER-VARIANTS`: Condition: `recommended_chain_disposition(&self)` is called when `detail` is a local adapter variant (`TlsHandshake`, `RpcTransport`, `AbiDecode`, `ArchiveRecovery`, `AccessScopeOrReceipt`, or `CapabilityDrift`). Decision: exhaustive `match` maps `TlsHandshake` (`XA-11@v2`) and `RpcTransport` (`XA-10@v3`) to `ChainDisposition::PreEffectFailure`, and maps `AbiDecode`, `ArchiveRecovery`, `AccessScopeOrReceipt`, and `CapabilityDrift` to `ChainDisposition::ValueRefusal` (`XA-04`). Dependency: none. Outcome: returns `ChainDisposition::PreEffectFailure` or `ChainDisposition::ValueRefusal`.
//! - `BRANCH-DISPOSITION-INNER-PORT-VARIANTS`:
//!   Condition: `recommended_chain_disposition(&self)` is called when `detail` carries an inner family-port error (`Clock`, `Hashing`, `Signature`, `Envelope`, `DeliveryProof`, or `Chain`).
//!   Decision: exhaustive `match` maps `ClockDisposition`, `HashingDisposition`, `SignatureDisposition`, `EnvelopeDisposition`, and `DeliveryProofDisposition` 1-to-1 onto `ChainDisposition` (`ValueRefusal`, `PreEffectFailure`, `SettledPostEffectFailure`, `AmbiguousInFlightFailure`), and returns `ChainError::disposition` directly on `Chain` (`XA-04`).
//!   Dependency: `ClockError::disposition` from [`clock_port::error`], `HashingError::disposition` from [`hashing_port::error`], `SignatureError::disposition` from [`signature_port::error`], `EnvelopeError::disposition` from [`envelope_port::error`], `DeliveryProofError::disposition` from [`proof_port::error`], and `ChainError::disposition` from [`chain_port::error`].
//!   Outcome: returns the exact matching `ChainDisposition`.
//!
//! Branches (`BaseChainError::into_chain_error`, `BaseChainError::into_chain_error_with_recovered_input`, and `BaseSingleUseRecoveryDisallowedError` accessors and `into_parts`):
//! - `BRANCH-INTO-CHAIN-ERROR-PRE-EFFECT`: Condition: `into_chain_error(self, params)` is called when `self.recommended_chain_disposition()` is `ChainDisposition::ValueRefusal` or `ChainDisposition::PreEffectFailure`. Decision: maps the disposition to `ChainPreEffectDisposition::{ValueRefusal, PreEffectFailure}`, boxes `self` unchanged as opaque member source (`Box::new(self)`), and constructs `ChainError` via `ChainError::from_valid` with `ChainIdentifier::Base`, `self.operation()`, `recovered_input: None`, and `params.observation_context` (`XA-04`). Dependency: `BaseChainError::recommended_chain_disposition`, `ChainError::from_valid` from [`chain_port::error`], and `ChainIdentifier::Base` from [`chain_port::ledger_views`]. Outcome: returns `ChainError` carrying `BaseChainError` unchanged for reference downcasting via `ChainError::downcast_member_source_ref::<BaseChainError>()`.
//! - `BRANCH-INTO-CHAIN-ERROR-POST-EFFECT`: Condition: `into_chain_error(self, params)` is called when `self.recommended_chain_disposition()` is `ChainDisposition::SettledPostEffectFailure` or `ChainDisposition::AmbiguousInFlightFailure`. Decision: maps the disposition to `ChainPostEffectDisposition::{SettledPostEffect, AmbiguousInFlight}`, boxes `self` unchanged as opaque member source (`Box::new(self)`), and constructs `ChainError` via `ChainError::from_valid` under `ChainValidFailureEnvelope::PostEffectMember` with `ChainIdentifier::Base`, `self.operation()`, and `params.observation_context` (`XA-04`). Dependency: `BaseChainError::recommended_chain_disposition`, `ChainError::from_valid` from [`chain_port::error`], and `ChainIdentifier::Base` from [`chain_port::ledger_views`]. Outcome: returns `ChainError` with zero single-use recovery inputs and downcastable `BaseChainError` source.
//! - `BRANCH-INTO-CHAIN-ERROR-WITH-RECOVERY-ADMITTED`: Condition: `into_chain_error_with_recovered_input(self, params)` is called when `self.recommended_chain_disposition()` is `ChainDisposition::ValueRefusal` or `ChainDisposition::PreEffectFailure`. Decision: maps the disposition to `ChainPreEffectDisposition`, boxes `self` unchanged as opaque member source, and moves `params.recovered_input` into `ChainValidFailureEnvelope::PreEffectMember` via `ChainError::from_valid` with `ChainIdentifier::Base` and `params.observation_context` (`XA-04`). Dependency: `BaseChainError::recommended_chain_disposition`, `ChainError::from_valid` from [`chain_port::error`], and `ChainIdentifier::Base` from [`chain_port::ledger_views`]. Outcome: returns `Ok(ChainError)` preserving both downcastable `BaseChainError` and move-recoverable `ChainRecoveredSingleUseInput`.
//! - `BRANCH-INTO-CHAIN-ERROR-WITH-RECOVERY-DISALLOWED`: Condition: `into_chain_error_with_recovered_input(self, params)` is called when `self.recommended_chain_disposition()` is `ChainDisposition::SettledPostEffectFailure` or `ChainDisposition::AmbiguousInFlightFailure`, or accessors / `into_parts` are called on `BaseSingleUseRecoveryDisallowedError`. Decision: refuses attaching single-use recovery to a post-effect or ambiguous in-flight disposition without dropping `self` or `params.recovered_input`, encapsulating both in `BaseSingleUseRecoveryDisallowedError` (`XA-04`). Dependency: `BaseChainError::recommended_chain_disposition`. Outcome: returns `Err(BaseSingleUseRecoveryDisallowedError)` exposing `disposition`, `error`, `recovered_input`, lossless `Error::source`, and consuming `into_parts(self) -> BaseSingleUseRecoveryDisallowedParts`.
//!
//! Branches (`BaseChainError::source` for `std::error::Error`, `BaseChainError::eq` for `PartialEq`, and secret-free `Debug` / `Display` across `BaseChainError`, `BaseErrorDomainAdmissionError`, and `BaseSingleUseRecoveryDisallowedError`):
//! - `BRANCH-ERROR-SOURCE-LOCAL-NONE`: Condition: `std::error::Error::source(&self)` is called on `BaseChainError` holding a local adapter variant (`TlsHandshake`, `RpcTransport`, `AbiDecode`, `ArchiveRecovery`, `AccessScopeOrReceipt`, or `CapabilityDrift`) or on `BaseErrorDomainAdmissionError`. Decision: exhaustive `match` reports no inner error source because all local adapter facts are owned directly without vendor handles. Dependency: none. Outcome: returns `None`.
//! - `BRANCH-ERROR-SOURCE-INNER-PORT-LOSSLESS-CHAIN`: Condition: `std::error::Error::source(&self)` is called on `BaseChainError` holding an inner family-port variant (`Clock`, `Hashing`, `Signature`, `Envelope`, `DeliveryProof`, or `Chain`), or on `BaseSingleUseRecoveryDisallowedError`. Decision: exhaustive `match` borrows the unchanged inner family-port error (or `&self.error` on `BaseSingleUseRecoveryDisallowedError`) as `&(dyn std::error::Error + 'static)` without lossy formatting or type erasure (`XA-04`). Dependency: none. Outcome: returns `Some(source)` enabling `downcast_ref` to `ClockError`, `HashingError`, `SignatureError`, `EnvelopeError`, `DeliveryProofError`, `ChainError`, or `BaseChainError`.
//! - `BRANCH-ERROR-EQUALITY-AND-SECRET-FREE-DIAGNOSTICS`:
//!   Condition: two `BaseChainError` or `BaseSingleUseRecoveryDisallowedError` values are compared via `PartialEq::eq`, or `BaseChainError`, `BaseErrorDomainAdmissionError`, or `BaseSingleUseRecoveryDisallowedError` is formatted via `Debug` or `Display`.
//!   Decision: `BaseChainError`'s `PartialEq::eq` compares `(operation, detail)` structurally (delegating to each inner family error's outer `PartialEq`), `BaseSingleUseRecoveryDisallowedError`'s `PartialEq::eq` compares `(disposition, error)` plus `recovered_input` by `(input_slot(), form_descriptor())` in non-test builds and constant-time `ChainRecoveredSingleUseInput::eq` under `#[cfg(any(test, feature = "test-support"))]`, and `Debug` / `Display` emit only canonical `name()` spellings, numeric metadata, closed form descriptors, and delegated inner-error `Display` with zero raw secret bytes and zero vendor handles (`XA-04`, `XA-10@v3`, `XA-11@v2`).
//!   Dependency: `ChainOperation::name` from [`chain_port::declaration`], `BaseEndpointRole::name` from [`crate::settings`], `BaseCapabilityCheckKind::name` from [`crate::service_declaration`], `ClockOperationKind::name` from [`clock_port::declaration`], `ChainDisposition::name`, `ChainReceiptSlot::slot_name`, and `ChainRecoveredSingleUseInput::{input_slot, form_descriptor}` from [`chain_port::error`], and owned identifier `name()` projections.
//!   Outcome: returns exact `bool` equality or secret-free `std::fmt::Result`.

mod identifiers;
mod interface;
#[cfg(any(test, feature = "test-support"))]
mod mock;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_conversion;

use std::fmt;

use chain_port::declaration::ChainOperation;
use chain_port::error::{
    ChainDisposition, ChainError, ChainPostEffectDisposition, ChainPreEffectDisposition,
    ChainRecoveredSingleUseInput, ChainValidErrorParams, ChainValidFailureEnvelope,
};
use chain_port::ledger_views::ChainIdentifier;
use clock_port::error::ClockDisposition;
use envelope_port::error::EnvelopeDisposition;
use hashing_port::error::HashingDisposition;
use proof_port::error::DeliveryProofDisposition;
use signature_port::error::SignatureDisposition;

use self::interface::BaseChainErrorInner;
pub use self::interface::{
    BaseAbiDecodeReason, BaseAbiDecodeReasonAdmissionReturn, BaseArchiveRecoveryReason,
    BaseArchiveRecoveryReasonAdmissionReturn, BaseChainError, BaseChainErrorConstructorParams,
    BaseChainErrorDetail, BaseChainErrorKind, BaseChainErrorKindAdmissionReturn, BaseErrorDomain,
    BaseErrorDomainAdmissionError, BaseErrorDomainAdmissionReturn, BaseHttpStatusCode,
    BaseHttpStatusCodeReturn, BaseIntoChainErrorParams, BaseIntoChainErrorWithRecoveryParams,
    BaseIntoChainErrorWithRecoveryReturn, BaseRpcTransportReason,
    BaseRpcTransportReasonAdmissionReturn, BaseSingleUseRecoveryDisallowedError,
    BaseSingleUseRecoveryDisallowedParts, BaseTlsRefusalReason,
    BaseTlsRefusalReasonAdmissionReturn,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock::{
    BaseChainErrorConstructorParamsOverrides, BaseHttpStatusCodeOverrides,
    BaseIntoChainErrorParamsOverrides, BaseIntoChainErrorWithRecoveryParamsOverrides,
    BaseSingleUseRecoveryDisallowedPartsOverrides, build_base_chain_error,
    build_base_chain_error_constructor_params, build_base_clock_chain_error,
    build_base_delivery_proof_chain_error, build_base_envelope_chain_error,
    build_base_hashing_chain_error, build_base_http_status_code, build_base_inner_chain_error,
    build_base_into_chain_error_params, build_base_into_chain_error_with_recovery_params,
    build_base_signature_chain_error, build_base_single_use_recovery_disallowed_error,
    build_base_single_use_recovery_disallowed_parts,
};

impl BaseChainErrorDetail {
    /// Classifies `self` into its copyable closed [`BaseChainErrorKind`].
    #[must_use]
    pub const fn kind(&self) -> BaseChainErrorKind {
        match self {
            Self::TlsHandshake { .. } => BaseChainErrorKind::TlsHandshakeRefused,
            Self::RpcTransport { .. } => BaseChainErrorKind::RpcTransportFailed,
            Self::AbiDecode { .. } => BaseChainErrorKind::AbiDecodeRefused,
            Self::ArchiveRecovery { .. } => BaseChainErrorKind::ArchiveRecoveryRefused,
            Self::AccessScopeOrReceipt { .. } => BaseChainErrorKind::AccessScopeOrReceiptRefused,
            Self::CapabilityDrift { .. } => BaseChainErrorKind::RuntimeCapabilityDrift,
            Self::Clock { .. } => BaseChainErrorKind::InnerClock,
            Self::Hashing(_) => BaseChainErrorKind::InnerHashing,
            Self::Signature(_) => BaseChainErrorKind::InnerSignature,
            Self::Envelope(_) => BaseChainErrorKind::InnerEnvelope,
            Self::DeliveryProof(_) => BaseChainErrorKind::InnerDeliveryProof,
            Self::Chain(_) => BaseChainErrorKind::InnerChain,
        }
    }
}

const fn map_clock_disposition(disposition: ClockDisposition) -> ChainDisposition {
    match disposition {
        ClockDisposition::ValueRefusal => ChainDisposition::ValueRefusal,
        ClockDisposition::PreEffectFailure => ChainDisposition::PreEffectFailure,
        ClockDisposition::SettledPostEffectFailure => ChainDisposition::SettledPostEffectFailure,
        ClockDisposition::AmbiguousInFlightFailure => ChainDisposition::AmbiguousInFlightFailure,
    }
}

const fn map_hashing_disposition(disposition: HashingDisposition) -> ChainDisposition {
    match disposition {
        HashingDisposition::ValueRefusal => ChainDisposition::ValueRefusal,
        HashingDisposition::PreEffectFailure => ChainDisposition::PreEffectFailure,
        HashingDisposition::SettledPostEffectFailure => ChainDisposition::SettledPostEffectFailure,
        HashingDisposition::AmbiguousInFlightFailure => ChainDisposition::AmbiguousInFlightFailure,
    }
}

const fn map_signature_disposition(disposition: SignatureDisposition) -> ChainDisposition {
    match disposition {
        SignatureDisposition::ValueRefusal => ChainDisposition::ValueRefusal,
        SignatureDisposition::PreEffectFailure => ChainDisposition::PreEffectFailure,
        SignatureDisposition::SettledPostEffectFailure => {
            ChainDisposition::SettledPostEffectFailure
        }
        SignatureDisposition::AmbiguousInFlightFailure => {
            ChainDisposition::AmbiguousInFlightFailure
        }
    }
}

const fn map_envelope_disposition(disposition: EnvelopeDisposition) -> ChainDisposition {
    match disposition {
        EnvelopeDisposition::ValueRefusal => ChainDisposition::ValueRefusal,
        EnvelopeDisposition::PreEffectFailure => ChainDisposition::PreEffectFailure,
        EnvelopeDisposition::SettledPostEffectFailure => ChainDisposition::SettledPostEffectFailure,
        EnvelopeDisposition::AmbiguousInFlightFailure => ChainDisposition::AmbiguousInFlightFailure,
    }
}

const fn map_delivery_proof_disposition(disposition: DeliveryProofDisposition) -> ChainDisposition {
    match disposition {
        DeliveryProofDisposition::ValueRefusal => ChainDisposition::ValueRefusal,
        DeliveryProofDisposition::PreEffectFailure => ChainDisposition::PreEffectFailure,
        DeliveryProofDisposition::SettledPostEffectFailure => {
            ChainDisposition::SettledPostEffectFailure
        }
        DeliveryProofDisposition::AmbiguousInFlightFailure => {
            ChainDisposition::AmbiguousInFlightFailure
        }
    }
}

impl BaseChainError {
    /// Constructs a pointer-sized, uniquely owned [`BaseChainError`] infallibly.
    #[must_use]
    pub fn new(params: BaseChainErrorConstructorParams) -> Self {
        Self {
            inner: Box::new(BaseChainErrorInner {
                operation: params.operation,
                detail: params.detail,
            }),
        }
    }

    /// Returns the `IChainPort` operation during which `self` occurred.
    #[must_use]
    pub fn operation(&self) -> ChainOperation {
        self.inner.operation
    }

    /// Returns the copyable closed [`BaseChainErrorKind`] classifying `self`.
    #[must_use]
    pub fn kind(&self) -> BaseChainErrorKind {
        self.inner.detail.kind()
    }

    /// Borrows the underlying [`BaseChainErrorDetail`].
    #[must_use]
    pub fn detail(&self) -> &BaseChainErrorDetail {
        &self.inner.detail
    }

    /// Projects the recommended concrete-independent [`ChainDisposition`] for `self`.
    #[must_use]
    pub fn recommended_chain_disposition(&self) -> ChainDisposition {
        match &self.inner.detail {
            BaseChainErrorDetail::TlsHandshake { .. }
            | BaseChainErrorDetail::RpcTransport { .. } => ChainDisposition::PreEffectFailure,
            BaseChainErrorDetail::AbiDecode { .. }
            | BaseChainErrorDetail::ArchiveRecovery { .. }
            | BaseChainErrorDetail::AccessScopeOrReceipt { .. }
            | BaseChainErrorDetail::CapabilityDrift { .. } => ChainDisposition::ValueRefusal,
            BaseChainErrorDetail::Clock { source, .. } => {
                map_clock_disposition(source.disposition())
            }
            BaseChainErrorDetail::Hashing(source) => map_hashing_disposition(source.disposition()),
            BaseChainErrorDetail::Signature(source) => {
                map_signature_disposition(source.disposition())
            }
            BaseChainErrorDetail::Envelope(source) => {
                map_envelope_disposition(source.disposition())
            }
            BaseChainErrorDetail::DeliveryProof(source) => {
                map_delivery_proof_disposition(source.disposition())
            }
            BaseChainErrorDetail::Chain(source) => source.disposition(),
        }
    }

    /// Consumes `self` and unboxes its owned [`BaseChainErrorDetail`] by move.
    #[must_use]
    pub fn into_detail(self) -> BaseChainErrorDetail {
        self.inner.detail
    }

    /// Wraps `self` unchanged as opaque `Base` member source inside [`ChainError`] without single-use recovery (`XA-04`).
    #[must_use]
    pub fn into_chain_error(self, params: BaseIntoChainErrorParams) -> ChainError {
        let operation = self.operation();
        let envelope = match self.recommended_chain_disposition() {
            ChainDisposition::ValueRefusal => ChainValidFailureEnvelope::PreEffectMember {
                disposition: ChainPreEffectDisposition::ValueRefusal,
                member: ChainIdentifier::Base,
                operation,
                source: Box::new(self),
                recovered_input: None,
            },
            ChainDisposition::PreEffectFailure => ChainValidFailureEnvelope::PreEffectMember {
                disposition: ChainPreEffectDisposition::PreEffectFailure,
                member: ChainIdentifier::Base,
                operation,
                source: Box::new(self),
                recovered_input: None,
            },
            ChainDisposition::SettledPostEffectFailure => {
                ChainValidFailureEnvelope::PostEffectMember {
                    disposition: ChainPostEffectDisposition::SettledPostEffect,
                    member: ChainIdentifier::Base,
                    operation,
                    source: Box::new(self),
                }
            }
            ChainDisposition::AmbiguousInFlightFailure => {
                ChainValidFailureEnvelope::PostEffectMember {
                    disposition: ChainPostEffectDisposition::AmbiguousInFlight,
                    member: ChainIdentifier::Base,
                    operation,
                    source: Box::new(self),
                }
            }
        };
        ChainError::from_valid(ChainValidErrorParams {
            envelope,
            observation_context: params.observation_context,
        })
    }

    /// Wraps `self` unchanged inside [`ChainError`] with `params.recovered_input` on pre-effect dispositions, or fails closed preserving both `self` and `params.recovered_input` (`XA-04`).
    pub fn into_chain_error_with_recovered_input(
        self,
        params: BaseIntoChainErrorWithRecoveryParams,
    ) -> BaseIntoChainErrorWithRecoveryReturn {
        let operation = self.operation();
        let disposition = self.recommended_chain_disposition();
        let pre_effect_disposition = match disposition {
            ChainDisposition::ValueRefusal => ChainPreEffectDisposition::ValueRefusal,
            ChainDisposition::PreEffectFailure => ChainPreEffectDisposition::PreEffectFailure,
            ChainDisposition::SettledPostEffectFailure
            | ChainDisposition::AmbiguousInFlightFailure => {
                return Err(BaseSingleUseRecoveryDisallowedError {
                    disposition,
                    error: self,
                    recovered_input: params.recovered_input,
                });
            }
        };
        Ok(ChainError::from_valid(ChainValidErrorParams {
            envelope: ChainValidFailureEnvelope::PreEffectMember {
                disposition: pre_effect_disposition,
                member: ChainIdentifier::Base,
                operation,
                source: Box::new(self),
                recovered_input: Some(params.recovered_input),
            },
            observation_context: params.observation_context,
        }))
    }
}

impl PartialEq for BaseChainError {
    fn eq(&self, other: &Self) -> bool {
        self.inner.operation == other.inner.operation && self.inner.detail == other.inner.detail
    }
}

impl Eq for BaseChainError {}

impl fmt::Debug for BaseChainError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BaseChainError")
            .field("operation", &self.inner.operation.name())
            .field("kind", &self.kind().name())
            .field("detail", &self.inner.detail)
            .finish()
    }
}

impl fmt::Display for BaseChainError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let op = self.inner.operation.name();
        match &self.inner.detail {
            BaseChainErrorDetail::TlsHandshake {
                endpoint_role,
                reason,
            } => write!(
                f,
                "base chain `{op}` tls handshake refused on `{}`: {}",
                endpoint_role.name(),
                reason.name()
            ),
            BaseChainErrorDetail::RpcTransport {
                endpoint_role,
                reason,
                attempts_made,
                http_status_code,
                json_rpc_code,
            } => {
                write!(
                    f,
                    "base chain `{op}` rpc transport failed on `{}`: {} (attempts={attempts_made}",
                    endpoint_role.name(),
                    reason.name()
                )?;
                if let Some(status) = http_status_code {
                    write!(f, ", http_status={}", status.as_u16())?;
                }
                if let Some(code) = json_rpc_code {
                    write!(f, ", json_rpc_code={code}")?;
                }
                write!(f, ")")
            }
            BaseChainErrorDetail::AbiDecode {
                reason,
                payload_byte_length,
            } => write!(
                f,
                "base chain `{op}` abi decode refused: {} (payload_bytes={payload_byte_length})",
                reason.name()
            ),
            BaseChainErrorDetail::ArchiveRecovery { reason } => write!(
                f,
                "base chain `{op}` archive recovery refused: {}",
                reason.name()
            ),
            BaseChainErrorDetail::AccessScopeOrReceipt { slot } => match slot {
                Some(receipt_slot) => write!(
                    f,
                    "base chain `{op}` access scope or receipt refused at `{}`",
                    receipt_slot.slot_name()
                ),
                None => write!(f, "base chain `{op}` access scope or receipt refused"),
            },
            BaseChainErrorDetail::CapabilityDrift { check } => write!(
                f,
                "base chain `{op}` runtime capability drift on `{}`",
                check.name()
            ),
            BaseChainErrorDetail::Clock { operation, source } => write!(
                f,
                "base chain `{op}` inner clock `{}` error: {source}",
                operation.name()
            ),
            BaseChainErrorDetail::Hashing(source) => {
                write!(f, "base chain `{op}` inner hashing error: {source}")
            }
            BaseChainErrorDetail::Signature(source) => {
                write!(f, "base chain `{op}` inner signature error: {source}")
            }
            BaseChainErrorDetail::Envelope(source) => {
                write!(f, "base chain `{op}` inner envelope error: {source}")
            }
            BaseChainErrorDetail::DeliveryProof(source) => {
                write!(f, "base chain `{op}` inner delivery proof error: {source}")
            }
            BaseChainErrorDetail::Chain(source) => {
                write!(f, "base chain `{op}` inner chain error: {source}")
            }
        }
    }
}

impl std::error::Error for BaseChainError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match &self.inner.detail {
            BaseChainErrorDetail::TlsHandshake { .. }
            | BaseChainErrorDetail::RpcTransport { .. }
            | BaseChainErrorDetail::AbiDecode { .. }
            | BaseChainErrorDetail::ArchiveRecovery { .. }
            | BaseChainErrorDetail::AccessScopeOrReceipt { .. }
            | BaseChainErrorDetail::CapabilityDrift { .. } => None,
            BaseChainErrorDetail::Clock { source, .. } => Some(source),
            BaseChainErrorDetail::Hashing(source) => Some(source),
            BaseChainErrorDetail::Signature(source) => Some(source),
            BaseChainErrorDetail::Envelope(source) => Some(source),
            BaseChainErrorDetail::DeliveryProof(source) => Some(source),
            BaseChainErrorDetail::Chain(source) => Some(source.as_ref()),
        }
    }
}

fn recovered_inputs_equal(
    left: &ChainRecoveredSingleUseInput,
    right: &ChainRecoveredSingleUseInput,
) -> bool {
    #[cfg(any(test, feature = "test-support"))]
    {
        left == right
    }
    #[cfg(not(any(test, feature = "test-support")))]
    {
        left.input_slot() == right.input_slot() && left.form_descriptor() == right.form_descriptor()
    }
}

impl PartialEq for BaseSingleUseRecoveryDisallowedParts {
    fn eq(&self, other: &Self) -> bool {
        self.disposition == other.disposition
            && self.error == other.error
            && recovered_inputs_equal(&self.recovered_input, &other.recovered_input)
    }
}

impl Eq for BaseSingleUseRecoveryDisallowedParts {}

impl BaseSingleUseRecoveryDisallowedError {
    /// Returns the post-effect or ambiguous in-flight [`ChainDisposition`] that refused recovery.
    #[must_use]
    pub fn disposition(&self) -> ChainDisposition {
        self.disposition
    }

    /// Borrows the preserved [`BaseChainError`].
    #[must_use]
    pub fn error(&self) -> &BaseChainError {
        &self.error
    }

    /// Borrows the preserved move-only [`ChainRecoveredSingleUseInput`].
    #[must_use]
    pub fn recovered_input(&self) -> &ChainRecoveredSingleUseInput {
        &self.recovered_input
    }

    /// Consumes `self` and returns `(disposition, error, recovered_input)` by move.
    #[must_use]
    pub fn into_parts(self) -> BaseSingleUseRecoveryDisallowedParts {
        BaseSingleUseRecoveryDisallowedParts {
            disposition: self.disposition,
            error: self.error,
            recovered_input: self.recovered_input,
        }
    }
}

impl PartialEq for BaseSingleUseRecoveryDisallowedError {
    fn eq(&self, other: &Self) -> bool {
        self.disposition == other.disposition
            && self.error == other.error
            && recovered_inputs_equal(&self.recovered_input, &other.recovered_input)
    }
}

impl Eq for BaseSingleUseRecoveryDisallowedError {}

impl fmt::Debug for BaseSingleUseRecoveryDisallowedError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BaseSingleUseRecoveryDisallowedError")
            .field("disposition", &self.disposition.name())
            .field("error", &self.error)
            .field(
                "recovered_input_slot",
                &self.recovered_input.input_slot().name(),
            )
            .field(
                "recovered_input_form",
                &self.recovered_input.form_descriptor(),
            )
            .finish()
    }
}

impl fmt::Display for BaseSingleUseRecoveryDisallowedError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "single-use recovery disallowed for disposition `{}` on slot `{}` (form={}): {}",
            self.disposition.name(),
            self.recovered_input.input_slot().name(),
            self.recovered_input.form_descriptor(),
            self.error
        )
    }
}

impl std::error::Error for BaseSingleUseRecoveryDisallowedError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.error)
    }
}
