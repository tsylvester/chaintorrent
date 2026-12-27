//! Pre-fold data-only settings admission for `adapter-submission-relayer` over [`protocol_products::deployment_identity`], [`protocol_products::key_commitment`], [`protocol_products::intent_and_voucher_forms`], and [`submission_port::declaration`].
//!
//! This leaf folder of `adapter-submission-relayer` has zero process-boundary dependencies, zero TLS or HTTP client crate types on its public surface, and zero production edges to sibling concretes or adapters.
//! It narrows untrusted raw JSON bytes and `serde_json::Value` configuration documents ahead of the composition-root DAG fold into a validated, strictly data-only `RelayerSubmissionSettings` value holding a normalized `https://` `RelayerEndpointUrl`, a receipt-verified `0-RTT`-rejecting `XA-11` TLS 1.3 `TlsProfileDescriptor` pinned to a pure `ML-DSA-87` server key commitment, Stage-1 `Base` `ERC-4337` and Stage-2 `Chain_PQ` native `LC07` `SponsorshipEnvelope`/`QuotaAllowance` bounds, checked-arithmetic `LC-10` liability ceilings, operational deadlines, and bounded exponential retry-backoff parameters, returning a distinct pre-fold configuration refusal (`RelayerSubmissionSettingsError`) on any out-of-bounds, unknown-key, secret-bearing, paid-routing, or malformed input.
//!
//! Requirements:
//! - `XA-01`
//! - `LC-10`
//! - `LC-13`
//! - `LC07`
//! - `RO-01`
//! - `RO-02`
//! - `XA-11`
//! - `X33`
//!
//! Architectural surface and owned types (strictly data-only, zero production `Default` implementations, zero TLS/HTTP crate types on the public surface, and zero shared prefix or suffix across any closed enum's variants):
//! - Document, URL, payload, liability-ceiling, deadline, and backoff bound constants (all defaults applied explicitly during untrusted JSON admission rather than via `Default`):
//!   - Shared bounds reused from [`protocol_products::deployment_identity`], [`protocol_products::key_commitment`], [`protocol_products::intent_and_voucher_forms`], and [`submission_port::declaration`]: `BYTES64_IDENTIFIER_BYTES` (`64`), `MIN_INTENT_CALL_PAYLOAD_BYTES` (`1`), `MAX_INTENT_CALL_PAYLOAD_BYTES` (`1_572_864`), `MIN_SUBMISSION_DEADLINE_MILLIS` (`100`), `MAX_SUBMISSION_DEADLINE_MILLIS` (`300_000`), `MIN_SPONSOR_UNITS` (`1`), `MAX_SPONSOR_UNITS` (`1_000_000_000_000_u64`), `MIN_QUOTA_ALLOWANCE_UNITS` (`1`), `MAX_QUOTA_ALLOWANCE_UNITS` (`100_000_000_000_000_u64`), `MIN_QUOTA_PERIOD_DURATION_SECONDS` (`1`), `MAX_QUOTA_PERIOD_DURATION_SECONDS` (`31_536_000_u64`), and `MAX_QUOTA_ALLOWED_ACTIONS` (`25`, excluding `IntentActionKind::Lock` per `RO-02`).
//!   - JSON document and URL bounds: `MAX_RELAYER_SETTINGS_JSON_BYTES` (`16_384`, bounding untrusted pre-parse settings allocation to `16 KiB` under `XA-01`), `MIN_RELAYER_ENDPOINT_URL_BYTES` (`10`, shortest `"https://a/"` with one-character host and root path or `"https://ab"`), `MAX_RELAYER_ENDPOINT_URL_BYTES` (`2_048`, bounding endpoint URLs against oversized header/log payloads), `PINNED_MLDSA87_COMMITMENT_HEX_BYTES` (`128`, exact lowercase hexadecimal encoding of `BYTES64_IDENTIFIER_BYTES`), `MIN_RELAYER_RESPONSE_BODY_BYTES` (`1_024`, `1 KiB` floor for JSON-RPC/HTTP relayer receipts), `MAX_RELAYER_RESPONSE_BODY_BYTES` (`262_144`, `256 KiB` ceiling bounding untrusted wire response reads under `XA-01`), and `DEFAULT_RELAYER_RESPONSE_BODY_BYTES` (`65_536`).
//!   - `LC-10` liability-ceiling bounds and defaults: `MIN_INTENTS_PER_IDENTITY_WINDOW` (`1_u32`), `MAX_INTENTS_PER_IDENTITY_WINDOW` (`10_000_u32`), `DEFAULT_MAX_PER_INTENT_SPONSOR_UNITS` (`1_000_000_u64`), `DEFAULT_MAX_PER_IDENTITY_WINDOW_UNITS` (`64_000_000_u64`), `DEFAULT_MAX_GLOBAL_WINDOW_UNITS` (`10_000_000_000_u64`), `DEFAULT_QUOTA_WINDOW_DURATION_SECONDS` (`86_400_u64`, `24` hours), and `DEFAULT_MAX_INTENTS_PER_IDENTITY_WINDOW` (`64_u32`).
//!   - Deadline and exponential retry-backoff bounds and defaults: `DEFAULT_RELAYER_REQUEST_DEADLINE_MILLIS` (`15_000_u64`), `MAX_RELAYER_RETRY_ATTEMPTS` (`8_u8`), `DEFAULT_RELAYER_RETRY_ATTEMPTS` (`3_u8`), `MIN_RELAYER_BACKOFF_MILLIS` (`50_u64`), `MAX_RELAYER_BACKOFF_MILLIS` (`60_000_u64`), `DEFAULT_INITIAL_BACKOFF_MILLIS` (`250_u64`), `DEFAULT_MAX_BACKOFF_MILLIS` (`10_000_u64`), `MIN_RELAYER_BACKOFF_MULTIPLIER` (`1_u8`), `MAX_RELAYER_BACKOFF_MULTIPLIER` (`4_u8`), and `DEFAULT_BACKOFF_MULTIPLIER` (`2_u8`).
//!   - Rationale for `MAX_RELAYER_RETRY_ATTEMPTS == 8` and `MAX_RELAYER_BACKOFF_MULTIPLIER == 4`: `4^8 == 65_536` fits cleanly inside `u64` checked multiplication without overflow while capping total retry amplification on unresponsive relayer endpoints.
//! - Closed configuration identifiers (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`), each declaring `ALL` in strictly ascending `Ord` and nonzero `u8` `wire_code` order (`0_u8` reserved and refused), total lowercase snake-case `const fn name(self) -> &'static str`, distinct nonzero `const fn wire_code(self) -> u8`, boundary text admission `try_from_name(name: &str)` (`TryFrom<&str>`), and boundary wire-code admission `try_from_wire_code(wire_code: u8)` (`TryFrom<u8>`) returning its named `*AdmissionReturn` alias (`Result<<Identifier>, RelayerSubmissionSettingsError>`):
//!   - `RelayerSettingsDomain` (`RelayerSettingsDomainAdmissionReturn`; `Domain`, `SchemaVersion`, `Field`, `JsonValueType`; spellings `"domain"`, `"schema_version"`, `"field"`, `"json_value_type"`, wire codes `1_u8..=4_u8`) typing unknown-spelling and unknown-wire-code refusals without holding closed-set names as text.
//!   - `RelayerSettingsSchemaVersion` (`RelayerSettingsSchemaVersionAdmissionReturn`; `V1`; spelling `"v1"`, wire code `1_u8`) identifying the additive JSON configuration document schema version admitted before the fold.
//!   - `RelayerSettingsField` (`RelayerSettingsFieldAdmissionReturn`; `SchemaVersion`, `EndpointUrl`, `PinnedMlDsa87KeyCommitmentHex`, `TlsFallbackFloorGroup`, `AcceptedChainNamespaces`, `AcceptedSponsorshipEnvelopeForms`, `AcceptedQuotaAllowanceForms`, `AcceptedActions`, `SupportedConfirmationTiers`, `MaxPerIntentSponsorUnits`, `MaxPerIdentityWindowUnits`, `MaxGlobalWindowUnits`, `QuotaWindowDurationSeconds`, `MaxIntentsPerIdentityPerWindow`, `RequestDeadlineMillis`, `MaxRetryAttempts`, `InitialBackoffMillis`, `MaxBackoffMillis`, `BackoffMultiplier`, `MaxCallPayloadBytes`, `MaxResponseBodyBytes`; spellings `"schema_version"` through `"max_response_body_bytes"`, wire codes `1_u8..=21_u8`) typing every admitted JSON settings key without holding closed-set field names as text.
//!   - `RelayerSettingsJsonValueType` (`RelayerSettingsJsonValueTypeAdmissionReturn`; `Text`, `StringArray`, `UnsignedInteger`; spellings `"text"`, `"string_array"`, `"unsigned_integer"`, wire codes `1_u8..=3_u8`) typing expected JSON field value shapes in pre-fold refusals without holding closed-set type names as text.
//! - Strictly data-only validated settings value objects (all fields private, constructed exclusively through `try_new` or `admit_relayer_submission_settings*`):
//!   - `RelayerEndpointUrl` (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, `Display`; private normalized `url: String`, `host: String`, `port: Option<u16>`, `path: String`, paired with `RelayerEndpointUrlConstructorParams { pub raw_url: String }` and `RelayerEndpointUrlAdmissionReturn = Result<RelayerEndpointUrl, RelayerSubmissionSettingsError>`):
//!     Enforces `MIN_RELAYER_ENDPOINT_URL_BYTES..=MAX_RELAYER_ENDPOINT_URL_BYTES`, mandatory `https://` scheme (refusing cleartext `http://` and all other schemes per `XA-11`), ASCII-only printable characters without whitespace or control bytes, zero embedded userinfo (`@` in authority refused so credentials never enter settings), zero query (`?`) and zero fragment (`#`), non-empty valid hostname (DNS labels or bracketed IPv6 literal), optional decimal port in `1..=65_535` (zero port and leading zeros refused), and path segments free of `.` and `..` traversal components; exposes `as_str(&self) -> &str`, `host(&self) -> &str`, `const fn port(&self) -> Option<u16>`, and `path(&self) -> &str`.
//!   - `RelayerLiabilityCeilings` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `Hash`; private `max_per_intent_sponsor_units: u64`, `max_per_identity_window_units: u64`, `max_global_window_units: u64`, `quota_window_duration_seconds: u64`, `max_intents_per_identity_per_window: u32`, paired with `RelayerLiabilityCeilingsConstructorParams` and `RelayerLiabilityCeilingsAdmissionReturn = Result<RelayerLiabilityCeilings, RelayerSubmissionSettingsError>`):
//!     Enforces `max_per_intent_sponsor_units` in `MIN_SPONSOR_UNITS..=MAX_SPONSOR_UNITS`, `max_per_identity_window_units` and `max_global_window_units` in `MIN_QUOTA_ALLOWANCE_UNITS..=MAX_QUOTA_ALLOWANCE_UNITS`, monotonic hierarchy `max_per_intent_sponsor_units <= max_per_identity_window_units <= max_global_window_units`, `quota_window_duration_seconds` in `MIN_QUOTA_PERIOD_DURATION_SECONDS..=MAX_QUOTA_PERIOD_DURATION_SECONDS`, `max_intents_per_identity_per_window` in `MIN_INTENTS_PER_IDENTITY_WINDOW..=MAX_INTENTS_PER_IDENTITY_WINDOW`, and bounded worst-case exposure `max_per_intent_sponsor_units.checked_mul(u64::from(max_intents_per_identity_per_window))` succeeding and remaining `<= MAX_QUOTA_ALLOWANCE_UNITS` (`LC-10`, `LC07`, `RO-01`); exposes read-only `const fn` accessors for every field.
//!   - `RelayerRetryBackoffPolicy` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `Hash`; private `request_deadline_millis: u64`, `max_retry_attempts: u8`, `initial_backoff_millis: u64`, `max_backoff_millis: u64`, `backoff_multiplier: u8`, paired with `RelayerRetryBackoffPolicyConstructorParams` and `RelayerRetryBackoffPolicyAdmissionReturn = Result<RelayerRetryBackoffPolicy, RelayerSubmissionSettingsError>`):
//!     Enforces `request_deadline_millis` in `MIN_SUBMISSION_DEADLINE_MILLIS..=MAX_SUBMISSION_DEADLINE_MILLIS`, `max_retry_attempts <= MAX_RELAYER_RETRY_ATTEMPTS`, `initial_backoff_millis` and `max_backoff_millis` in `MIN_RELAYER_BACKOFF_MILLIS..=MAX_RELAYER_BACKOFF_MILLIS` with `initial_backoff_millis <= max_backoff_millis <= request_deadline_millis`, and `backoff_multiplier` in `MIN_RELAYER_BACKOFF_MULTIPLIER..=MAX_RELAYER_BACKOFF_MULTIPLIER`; exposes `const fn` accessors and `backoff_delay_millis_for_attempt(&self, attempt_index: u8) -> Option<u64>` computing bounded exponential backoff via `u64::checked_mul` clamped to `max_backoff_millis` (`None` when `attempt_index >= max_retry_attempts`).
//!   - `RelayerSubmissionSettings` (`Clone`, `Debug`, `PartialEq`, `Eq`; private `schema_version: RelayerSettingsSchemaVersion`, `endpoint_url: RelayerEndpointUrl`, `tls_profile: TlsProfileDescriptor`, `accepted_chain_namespaces: BTreeSet<Caip2ChainNamespace>`, `accepted_sponsorship_envelope_forms: BTreeSet<SponsorshipEnvelopeFormDescriptor>`, `accepted_quota_allowance_forms: BTreeSet<QuotaAllowanceFormDescriptor>`, `accepted_actions: BTreeSet<IntentActionKind>`, `supported_confirmation_tiers: BTreeSet<SettlementTierIdentifier>`, `liability_ceilings: RelayerLiabilityCeilings`, `retry_backoff: RelayerRetryBackoffPolicy`, `max_call_payload_bytes: usize`, `max_response_body_bytes: usize`, paired with `RelayerSubmissionSettingsConstructorParams` and `RelayerSettingsAdmissionReturn = Result<RelayerSubmissionSettings, RelayerSubmissionSettingsError>`):
//!     - Constructed via `RelayerSubmissionSettings::try_new(params: RelayerSubmissionSettingsConstructorParams) -> RelayerSettingsAdmissionReturn`, enforcing:
//!       - `tls_profile` has form `TlsProfileDescriptorFormDescriptor::PinnedMlDsa87Channel` and passes `TlsProfileDescriptor::decode_receipt` from [`protocol_products::key_commitment`] (guaranteeing `0-RTT` disabled, `0x11ED` primary, `0x11ED`/`0x11EC` floor, `0x1302` cipher, classical ECDHE and `KyberDraft` disabled, `FIPS 203` `ek` validation and hedged RNG enabled, and non-zero pinned `ML-DSA-87` server key commitment under `XA-11`);
//!       - `accepted_chain_namespaces` is non-empty (`Eip155` and/or `ChainPq`);
//!       - `accepted_sponsorship_envelope_forms` is non-empty and its set of `form.caip2_namespace()` values equals `accepted_chain_namespaces` exactly (Stage-1 `Base` `BaseErc4337Paymaster` and/or Stage-2 `Chain_PQ` `ChainPqNativeMlDsa87`, `LC07`, `RO-01`);
//!       - `accepted_quota_allowance_forms` is non-empty whenever `accepted_chain_namespaces` contains `Caip2ChainNamespace::ChainPq` (`LC07`) and empty when `ChainPq` is excluded;
//!       - `accepted_actions` is non-empty, bounded to `MAX_QUOTA_ALLOWED_ACTIONS`, and every action satisfies `is_action_sponsorable_on_free_path` from [`submission_port::declaration`] (refusing `IntentActionKind::Lock` per `RO-02`);
//!       - `supported_confirmation_tiers` is non-empty;
//!       - `max_call_payload_bytes` lies in `MIN_INTENT_CALL_PAYLOAD_BYTES..=MAX_INTENT_CALL_PAYLOAD_BYTES` and `max_response_body_bytes` lies in `MIN_RELAYER_RESPONSE_BODY_BYTES..=MAX_RELAYER_RESPONSE_BODY_BYTES`.
//!     - Exposes read-only accessors for every validated field plus fixed-policy projections: `const fn funding_mode(&self) -> SubmissionFundingMode` (`SubmissionFundingMode::Sponsored`, `RO-01`), `const fn payment_class(&self) -> SubmissionPaymentClassForm` (`SubmissionPaymentClassForm::ZeroPricedFreePath`, `RO-02`), and `const fn replay_keying_mode(&self) -> ReplayKeyingModeIdentifier` (`ReplayKeyingModeIdentifier::IntentCounter`, `X33`).
//! - Standalone four-slot pre-fold JSON settings admission functions (narrowing untrusted `serde_json::Value` and raw JSON bytes on entry with strict unknown-key refusal and explicit defaults):
//!   - `RelayerSettingsAdmissionDeps` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, zero external ports because settings admission is pure pre-fold validation), `RelayerSettingsAdmissionParams { pub max_document_bytes: usize }` (enforcing `1..=MAX_RELAYER_SETTINGS_JSON_BYTES`), `RelayerSettingsAdmissionPayload<'a> { pub document: &'a serde_json::Value }`, and `RelayerSettingsRawBytesPayload<'a> { pub raw_json: &'a [u8] }`.
//!   - `admit_relayer_submission_settings(deps: &RelayerSettingsAdmissionDeps, params: RelayerSettingsAdmissionParams, payload: RelayerSettingsAdmissionPayload<'_>) -> RelayerSettingsAdmissionReturn` (function type `AdmitRelayerSubmissionSettingsFn`):
//!     - Admits a JSON object holding mandatory `"schema_version"` (`"v1"`), `"endpoint_url"` (`https://...`), and `"pinned_mldsa87_key_commitment_hex"` (`128` lowercase hex chars decoding to non-zero `[u8; 64]`).
//!     - Admits optional bounded fields with explicit defaults: `"tls_fallback_floor_group"` (default `"x25519_mlkem768"`), `"accepted_chain_namespaces"` (default `["eip155", "chainpq"]`), `"accepted_sponsorship_envelope_forms"` (default matching accepted namespaces), `"accepted_quota_allowance_forms"` (default all three when `chainpq` is accepted, empty otherwise), `"accepted_actions"` (default all `25` sponsorable actions excluding `"lock"`), `"supported_confirmation_tiers"` (default all four tiers), `"max_per_intent_sponsor_units"`, `"max_per_identity_window_units"`, `"max_global_window_units"`, `"quota_window_duration_seconds"`, `"max_intents_per_identity_per_window"`, `"request_deadline_millis"`, `"max_retry_attempts"`, `"initial_backoff_millis"`, `"max_backoff_millis"`, `"backoff_multiplier"`, `"max_call_payload_bytes"`, and `"max_response_body_bytes"`.
//!     - Refuses non-object JSON values, any unknown or extra JSON key (including `"zero_rtt_early_data_enabled"`, `"classical_only_ecdhe_enabled"`, `"funding_mode"`, `"bundler_url"`, or secret keys), wrong JSON types, duplicate array elements, invalid spellings, out-of-range integers, invalid hex, and all-zero commitments.
//!   - `admit_relayer_submission_settings_bytes(deps: &RelayerSettingsAdmissionDeps, params: RelayerSettingsAdmissionParams, payload: RelayerSettingsRawBytesPayload<'_>) -> RelayerSettingsAdmissionReturn` (function type `AdmitRelayerSubmissionSettingsBytesFn`):
//!     - Validates `params.max_document_bytes` (`1..=MAX_RELAYER_SETTINGS_JSON_BYTES`), refuses empty or oversized `payload.raw_json` ahead of UTF-8 or JSON parsing (`XA-01`), parses `serde_json::Value` via `serde_json::from_slice`, and delegates to `admit_relayer_submission_settings`.
//! - Distinct pre-fold configuration refusal error `RelayerSubmissionSettingsError` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`, holding zero `Arc`/`Rc`, zero raw secret bytes, and zero HTTP/TLS crate error types, delegating `std::error::Error::source` solely to `DeploymentIdentity`, `KeyCommitment`, `IntentAndVoucherForms`, and `SubmissionDeclaration`):
//!   - Upstream-error and identifier variants: `DeploymentIdentity(DeploymentIdentityError)`, `KeyCommitment(KeyCommitmentError)`, `IntentAndVoucherForms(IntentAndVoucherFormsError)`, `SubmissionDeclaration(SubmissionDeclarationError)`, `UnknownIdentifierName { domain: RelayerSettingsDomain, unrecognized_name: String }`, and `UnknownWireCode { domain: RelayerSettingsDomain, wire_code: u8 }`.
//!   - Document-framing and JSON-admission variants: `InvalidMaxDocumentBytes { actual_bytes: usize, max_bytes: usize }`, `EmptySettingsDocument`, `SettingsDocumentExceedsMaximum { actual_bytes: usize, max_bytes: usize }`, `InvalidSettingsJsonSyntax`, `SettingsDocumentNotObject`, `UnknownSettingsField { field_name: String }`, `MissingRequiredSettingsField { field: RelayerSettingsField }`, `InvalidSettingsFieldType { field: RelayerSettingsField, expected_type: RelayerSettingsJsonValueType }`, `DuplicateArrayEntry { field: RelayerSettingsField, entry_name: String }`, and `InvalidPinnedKeyCommitmentHex { byte_length: usize }`.
//!   - Endpoint URL and TLS-profile variants: `EndpointUrlLengthOutOfBounds { actual_bytes: usize, min_bytes: usize, max_bytes: usize }`, `EndpointUrlRequiresHttpsScheme`, `EndpointUrlContainsForbiddenCharacter`, `EndpointUrlContainsUserinfo`, `EndpointUrlContainsQueryOrFragment`, `EndpointUrlInvalidAuthority`, `EndpointUrlInvalidPort`, `EndpointUrlInvalidPathTraversal`, and `TlsProfileRequiresPinnedMlDsa87Channel { actual_form: TlsProfileDescriptorFormDescriptor }`.
//!   - Namespace, sponsorship, quota, action, tier, and payload-bound variants: `EmptyAcceptedChainNamespaces`, `EmptyAcceptedSponsorshipEnvelopeForms`, `SponsorshipNamespaceSetMismatch`, `MissingQuotaAllowanceFormsForChainPq`, `UnexpectedQuotaAllowanceFormsWithoutChainPq`, `EmptyAcceptedActions`, `AcceptedActionCountExceedsMaximum { actual_count: usize, max_count: usize }`, `UnsponsorableActionRefused { action_kind: IntentActionKind }`, `EmptySupportedConfirmationTiers`, `CallPayloadBoundOutOfBounds { actual_bytes: usize, min_bytes: usize, max_bytes: usize }`, and `ResponseBodyBoundOutOfBounds { actual_bytes: usize, min_bytes: usize, max_bytes: usize }`.
//!   - Liability-ceiling variants: `PerIntentSponsorUnitsOutOfBounds { actual_units: u64, min_units: u64, max_units: u64 }`, `PerIdentityWindowUnitsOutOfBounds { actual_units: u64, min_units: u64, max_units: u64 }`, `GlobalWindowUnitsOutOfBounds { actual_units: u64, min_units: u64, max_units: u64 }`, `PerIntentExceedsPerIdentityCeiling { per_intent_units: u64, per_identity_units: u64 }`, `PerIdentityExceedsGlobalCeiling { per_identity_units: u64, global_units: u64 }`, `QuotaWindowDurationOutOfBounds { actual_seconds: u64, min_seconds: u64, max_seconds: u64 }`, `IntentsPerIdentityWindowOutOfBounds { actual_count: u32, min_count: u32, max_count: u32 }`, and `IdentityWindowExposureExceedsCeiling { per_intent_units: u64, max_intents: u32, max_exposure_units: u64 }`.
//!   - Deadline and retry-backoff variants: `RequestDeadlineOutOfBounds { actual_millis: u64, min_millis: u64, max_millis: u64 }`, `RetryAttemptsExceedsMaximum { actual_attempts: u8, max_attempts: u8 }`, `BackoffMillisOutOfBounds { actual_millis: u64, min_millis: u64, max_millis: u64 }`, `InitialBackoffExceedsMaxBackoff { initial_millis: u64, max_millis: u64 }`, `MaxBackoffExceedsRequestDeadline { max_backoff_millis: u64, request_deadline_millis: u64 }`, and `BackoffMultiplierOutOfBounds { actual_multiplier: u8, min_multiplier: u8, max_multiplier: u8 }`.
//! - Behind `#[cfg(any(test, feature = "test-support"))]`:
//!   - Owned-object `<Type>Overrides` and `build_<type>` builders for `RelayerEndpointUrlConstructorParams`, `RelayerEndpointUrl`, `RelayerLiabilityCeilingsConstructorParams`, `RelayerLiabilityCeilings`, `RelayerRetryBackoffPolicyConstructorParams`, `RelayerRetryBackoffPolicy`, `RelayerSubmissionSettingsConstructorParams`, `RelayerSubmissionSettings`, `RelayerSettingsAdmissionDeps`, `RelayerSettingsAdmissionParams`, `RelayerSettingsAdmissionPayload` (taking handed borrow `document: &'a serde_json::Value`), `RelayerSettingsRawBytesPayload` (taking handed borrow `raw_json: &'a [u8]`), and `RelayerSettingsFuzzRegressionCase { pub raw_input: Vec<u8> }`.
//!   - Standalone function mocks `mock_admit_relayer_submission_settings` (`AdmitRelayerSubmissionSettingsFn`) and `mock_admit_relayer_submission_settings_bytes` (`AdmitRelayerSubmissionSettingsBytesFn`).
//!   - Multi-sample seeded `proptest` strategies (`RelayerSubmissionSettingsStrategy = BoxedStrategy<RelayerSubmissionSettings>`, `RelayerSettingsJsonBytesStrategy = BoxedStrategy<Vec<u8>>`, `RelayerSettingsJsonValueStrategy = BoxedStrategy<serde_json::Value>`): `arb_relayer_submission_settings`, `arb_relayer_submission_settings_json_bytes`, `arb_malformed_relayer_settings_json_bytes`, and `arb_malformed_relayer_settings_json_value` generating oversized frames, invalid JSON, unknown keys, non-HTTPS/userinfo/query/fragment URLs, bad hex/all-zero commitments, `Lock` in actions, overflowing `LC-10` ceilings, and inverted deadline/backoff bounds.
//! - Coverage-guided fuzz target `fuzz/fuzz_targets/settings.rs` in `packages/adapter-submission-relayer/fuzz` exercising strictly the public and `test-support` surface across `admit_relayer_submission_settings_bytes`, `admit_relayer_submission_settings`, `RelayerEndpointUrl::try_new`, and closed identifier `try_from_name` / `try_from_wire_code` admissions, seeded from `arb_malformed_relayer_settings_json_bytes` with reduced failing inputs persisted as `RelayerSettingsFuzzRegressionCase` fixtures replayed by the unit tests (`XA-01`).
//!
//! Branches (`RelayerSettingsDomain`, `RelayerSettingsSchemaVersion`, `RelayerSettingsField`, and `RelayerSettingsJsonValueType` `ALL`, `Ord`, `name`, `wire_code`, `try_from_name`, `try_from_wire_code`):
//! - `BRANCH-SETTINGS-IDENTIFIER-ORDER-SPELLING-AND-CODE`: Condition: `ALL`, `Ord::cmp`, `name(self)`, or `wire_code(self)` is evaluated on `RelayerSettingsDomain`, `RelayerSettingsSchemaVersion`, `RelayerSettingsField`, or `RelayerSettingsJsonValueType`.
//!   Decision: derived `Ord` matches strictly ascending `ALL` and nonzero `u8` `wire_code` order (`1_u8..=N_u8`, `0_u8` reserved), and exhaustive `match` maps each variant to its distinct static lowercase snake-case `&'static str` spelling and `u8` code.
//!   Dependency: none.
//!   Outcome: returns the canonical `&'static str`, nonzero `u8`, or ascending ordering.
//! - `BRANCH-SETTINGS-IDENTIFIER-ADMIT-KNOWN`: Condition: boundary `name` or `wire_code` matches a declared variant in `RelayerSettingsDomain::ALL`, `RelayerSettingsSchemaVersion::ALL`, `RelayerSettingsField::ALL`, or `RelayerSettingsJsonValueType::ALL`.
//!   Decision: total spelling scan or exhaustive wire-code match selects the unique owning variant.
//!   Dependency: `<Identifier>::name` or `<Identifier>::wire_code`.
//!   Outcome: returns `Ok(variant)`.
//! - `BRANCH-SETTINGS-IDENTIFIER-REFUSE-UNKNOWN`: Condition: boundary `name` or `wire_code` (including `0_u8` or unsupported schema versions like `"v2"`) matches no declared variant.
//!   Decision: boundary admission fails closed.
//!   Dependency: `<Identifier>::name` or `<Identifier>::wire_code`.
//!   Outcome: returns `Err(RelayerSubmissionSettingsError::UnknownIdentifierName { domain, unrecognized_name })` or `Err(RelayerSubmissionSettingsError::UnknownWireCode { domain, wire_code })`.
//!
//! Branches (`RelayerEndpointUrl::try_new`):
//! - `BRANCH-ENDPOINT-URL-LENGTH-OUT-OF-BOUNDS`: Condition: `params.raw_url.len()` lies outside `MIN_RELAYER_ENDPOINT_URL_BYTES..=MAX_RELAYER_ENDPOINT_URL_BYTES` (`10..=2_048`).
//!   Decision: rejects empty, truncated, or oversized endpoint URLs ahead of parsing (`XA-01`).
//!   Dependency: none.
//!   Outcome: returns `Err(RelayerSubmissionSettingsError::EndpointUrlLengthOutOfBounds { actual_bytes, min_bytes, max_bytes })`.
//! - `BRANCH-ENDPOINT-URL-NON-HTTPS-SCHEME`: Condition: `params.raw_url` is within length bounds and does not begin with exact lowercase `"https://"` (including `"http://"` or mixed-case schemes).
//!   Decision: refuses cleartext or non-HTTPS relayer transport schemes (`XA-11`).
//!   Dependency: none.
//!   Outcome: returns `Err(RelayerSubmissionSettingsError::EndpointUrlRequiresHttpsScheme)`.
//! - `BRANCH-ENDPOINT-URL-FORBIDDEN-CHARS-OR-COMPONENTS`: Condition: `params.raw_url` begins with `"https://"` and contains non-ASCII, whitespace, or control bytes, contains `'@'` in the authority, contains `'?'` or `'#'`, has an empty or syntactically invalid host, has an invalid port (`0`, `> 65_535`, non-digit, or leading zero), or contains `.` or `..` path traversal segments.
//!   Decision: rejects unsafe URL characters, embedded credentials, query/fragment smuggling, invalid host/port syntax, or path traversal (`XA-01`, `XA-11`).
//!   Dependency: none.
//!   Outcome: returns the matching `Err(RelayerSubmissionSettingsError::EndpointUrl*)` variant.
//! - `BRANCH-ENDPOINT-URL-VALID`: Condition: `params.raw_url` satisfies length, `"https://"` scheme, printable ASCII, authority host/optional port, and clean normalized path checks.
//!   Decision: stores private normalized `url`, `host`, `port`, and `path` fields without invoking any external HTTP/URL crate.
//!   Dependency: none.
//!   Outcome: returns `Ok(RelayerEndpointUrl)`.
//!
//! Branches (`RelayerLiabilityCeilings::try_new`):
//! - `BRANCH-LIABILITY-CEILINGS-OUT-OF-BOUNDS-OR-INVERTED`: Condition: any field of `RelayerLiabilityCeilingsConstructorParams` lies outside its declared `[MIN_*, MAX_*]` bounds, or `max_per_intent_sponsor_units > max_per_identity_window_units`, or `max_per_identity_window_units > max_global_window_units`.
//!   Decision: refuses out-of-range or inverted `LC-10` / `LC07` sponsorship liability ceilings.
//!   Dependency: none.
//!   Outcome: returns the matching `Err(RelayerSubmissionSettingsError::PerIntentSponsorUnitsOutOfBounds | PerIdentityWindowUnitsOutOfBounds | GlobalWindowUnitsOutOfBounds | PerIntentExceedsPerIdentityCeiling | PerIdentityExceedsGlobalCeiling | QuotaWindowDurationOutOfBounds | IntentsPerIdentityWindowOutOfBounds)`.
//! - `BRANCH-LIABILITY-CEILINGS-EXPOSURE-OVERFLOW`: Condition: all individual bounds and inequalities hold, and `max_per_intent_sponsor_units.checked_mul(u64::from(max_intents_per_identity_per_window))` returns `None` or a product strictly greater than `MAX_QUOTA_ALLOWANCE_UNITS` (`100_000_000_000_000_u64`).
//!   Decision: checked multiplication refuses overflowing or above-ceiling worst-case per-identity window exposure (`LC-10`).
//!   Dependency: `u64::checked_mul`.
//!   Outcome: returns `Err(RelayerSubmissionSettingsError::IdentityWindowExposureExceedsCeiling { per_intent_units, max_intents, max_exposure_units: MAX_QUOTA_ALLOWANCE_UNITS })`.
//! - `BRANCH-LIABILITY-CEILINGS-VALID`: Condition: all bounds, monotonic hierarchy checks, and checked-multiplication exposure check pass.
//!   Decision: constructs `RelayerLiabilityCeilings` holding private validated ceilings.
//!   Dependency: `u64::checked_mul`.
//!   Outcome: returns `Ok(RelayerLiabilityCeilings)`.
//!
//! Branches (`RelayerRetryBackoffPolicy::try_new` and `RelayerRetryBackoffPolicy::backoff_delay_millis_for_attempt`):
//! - `BRANCH-RETRY-BACKOFF-INVALID-BOUNDS`: Condition: `request_deadline_millis` lies outside `MIN_SUBMISSION_DEADLINE_MILLIS..=MAX_SUBMISSION_DEADLINE_MILLIS`, `max_retry_attempts > MAX_RELAYER_RETRY_ATTEMPTS`, `initial_backoff_millis` or `max_backoff_millis` lies outside `MIN_RELAYER_BACKOFF_MILLIS..=MAX_RELAYER_BACKOFF_MILLIS`, `initial_backoff_millis > max_backoff_millis`, `max_backoff_millis > request_deadline_millis`, or `backoff_multiplier` lies outside `MIN_RELAYER_BACKOFF_MULTIPLIER..=MAX_RELAYER_BACKOFF_MULTIPLIER`.
//!   Decision: refuses unbounded, sub-handshake, or inverted deadline/backoff configuration (`XA-01`, `RO-01`).
//!   Dependency: none.
//!   Outcome: returns the matching `Err(RelayerSubmissionSettingsError::RequestDeadlineOutOfBounds | RetryAttemptsExceedsMaximum | BackoffMillisOutOfBounds | InitialBackoffExceedsMaxBackoff | MaxBackoffExceedsRequestDeadline | BackoffMultiplierOutOfBounds)`.
//! - `BRANCH-RETRY-BACKOFF-VALID`: Condition: all deadline, retry-count, backoff, and multiplier bounds hold.
//!   Decision: constructs `RelayerRetryBackoffPolicy`.
//!   Dependency: none.
//!   Outcome: returns `Ok(RelayerRetryBackoffPolicy)`.
//! - `BRANCH-RETRY-BACKOFF-ATTEMPT-EXHAUSTED`: Condition: `attempt_index >= self.max_retry_attempts` in `backoff_delay_millis_for_attempt`.
//!   Decision: halts retry scheduling once the declared retry ceiling is reached.
//!   Dependency: none.
//!   Outcome: returns `None`.
//! - `BRANCH-RETRY-BACKOFF-DELAY-COMPUTED`: Condition: `attempt_index < self.max_retry_attempts` in `backoff_delay_millis_for_attempt`.
//!   Decision: iteratively multiplies `self.initial_backoff_millis` by `u64::from(self.backoff_multiplier)` `attempt_index` times using `u64::checked_mul`, clamping to `self.max_backoff_millis` on ceiling hit or overflow.
//!   Dependency: `u64::checked_mul`.
//!   Outcome: returns `Some(clamped_delay_millis)` in `self.initial_backoff_millis..=self.max_backoff_millis`.
//!
//! Branches (`RelayerSubmissionSettings::try_new`):
//! - `BRANCH-SETTINGS-TLS-PROFILE-REFUSAL`: Condition: `params.tls_profile.form_descriptor() != TlsProfileDescriptorFormDescriptor::PinnedMlDsa87Channel`, or `params.tls_profile.decode_receipt(TlsProfileDescriptorReceiptParams { accepted_form: TlsProfileDescriptorFormDescriptor::PinnedMlDsa87Channel })` returns `Err(error)`.
//!   Decision: enforces `0-RTT`-rejecting `XA-11` TLS 1.3 with pinned pure `ML-DSA-87` server authentication ahead of accepting relayer settings (`XA-11`, `X33`).
//!   Dependency: `TlsProfileDescriptor::form_descriptor` and `TlsProfileDescriptor::decode_receipt` from [`protocol_products::key_commitment`].
//!   Outcome: returns `Err(RelayerSubmissionSettingsError::TlsProfileRequiresPinnedMlDsa87Channel { actual_form })` or `Err(RelayerSubmissionSettingsError::KeyCommitment(error))`.
//! - `BRANCH-SETTINGS-NAMESPACE-OR-SPONSORSHIP-MISMATCH`: Condition: `params.accepted_chain_namespaces` is empty, `params.accepted_sponsorship_envelope_forms` is empty, the set of `form.caip2_namespace()` across `params.accepted_sponsorship_envelope_forms` does not equal `params.accepted_chain_namespaces`, `ChainPq` is accepted while `params.accepted_quota_allowance_forms` is empty, or `ChainPq` is absent while `params.accepted_quota_allowance_forms` is non-empty.
//!   Decision: enforces exact alignment between admitted chains and Stage-1 `Base` `ERC-4337` / Stage-2 `Chain_PQ` `LC07` sponsorship and quota forms (`LC07`, `LC-13`, `RO-01`).
//!   Dependency: `SponsorshipEnvelopeFormDescriptor::caip2_namespace` from [`submission_port::declaration`].
//!   Outcome: returns `Err(RelayerSubmissionSettingsError::EmptyAcceptedChainNamespaces | EmptyAcceptedSponsorshipEnvelopeForms | SponsorshipNamespaceSetMismatch | MissingQuotaAllowanceFormsForChainPq | UnexpectedQuotaAllowanceFormsWithoutChainPq)`.
//! - `BRANCH-SETTINGS-ACTIONS-TIERS-OR-BOUNDS-REFUSAL`: Condition: `params.accepted_actions` is empty, exceeds `MAX_QUOTA_ALLOWED_ACTIONS`, or contains an action failing `is_action_sponsorable_on_free_path` (`IntentActionKind::Lock`, `RO-02`); or `params.supported_confirmation_tiers` is empty; or `params.max_call_payload_bytes` or `params.max_response_body_bytes` lies outside its declared `[MIN_*, MAX_*]` bounds.
//!   Decision: enforces free-path sponsorship action policy (`RO-02`), confirmation-tier coverage (`LC-13`), and untrusted payload/response size ceilings (`XA-01`).
//!   Dependency: `is_action_sponsorable_on_free_path` from [`submission_port::declaration`].
//!   Outcome: returns `Err(RelayerSubmissionSettingsError::EmptyAcceptedActions | AcceptedActionCountExceedsMaximum | UnsponsorableActionRefused | EmptySupportedConfirmationTiers | CallPayloadBoundOutOfBounds | ResponseBodyBoundOutOfBounds)`.
//! - `BRANCH-SETTINGS-CONSTRUCT-VALID`: Condition: TLS profile receipt verification, namespace/sponsorship/quota alignment, free-path action policy, confirmation-tier non-emptiness, and payload/response bounds all succeed.
//!   Decision: constructs immutable `RelayerSubmissionSettings` projecting fixed `SubmissionFundingMode::Sponsored`, `SubmissionPaymentClassForm::ZeroPricedFreePath`, and `ReplayKeyingModeIdentifier::IntentCounter`.
//!   Dependency: `TlsProfileDescriptor::decode_receipt` and `is_action_sponsorable_on_free_path`.
//!   Outcome: returns `Ok(RelayerSubmissionSettings)`.
//!
//! Branches (`admit_relayer_submission_settings_bytes` and `admit_relayer_submission_settings`):
//! - `BRANCH-ADMIT-BYTES-BOUNDS-OR-SYNTAX-REFUSAL`: Condition: `params.max_document_bytes` lies outside `1..=MAX_RELAYER_SETTINGS_JSON_BYTES`, `payload.raw_json` is empty or exceeds `params.max_document_bytes`, or `serde_json::from_slice` fails.
//!   Decision: enforces pre-parse document ceiling and JSON syntax validation before allocating typed settings (`XA-01`).
//!   Dependency: `serde_json::from_slice`.
//!   Outcome: returns `Err(RelayerSubmissionSettingsError::InvalidMaxDocumentBytes | EmptySettingsDocument | SettingsDocumentExceedsMaximum | InvalidSettingsJsonSyntax)`.
//! - `BRANCH-ADMIT-JSON-STRUCTURE-OR-UNKNOWN-FIELD-REFUSAL`: Condition: `payload.document` is not a JSON object, omits any required field (`"schema_version"`, `"endpoint_url"`, `"pinned_mldsa87_key_commitment_hex"`), contains any unrecognized or forbidden field (including `"zero_rtt_early_data_enabled"`, `"funding_mode"`, `"bundler_url"`, or secret keys), has a wrong JSON value type, or contains duplicate array entries.
//!   Decision: fails closed on any structural violation, extra key, type mismatch, or duplicate closed-set spelling (`XA-01`, `RO-01`, `RO-02`, `XA-11`).
//!   Dependency: none.
//!   Outcome: returns `Err(RelayerSubmissionSettingsError::SettingsDocumentNotObject | MissingRequiredSettingsField | UnknownSettingsField | InvalidSettingsFieldType | DuplicateArrayEntry)`.
//! - `BRANCH-ADMIT-JSON-FIELD-SEMANTICS-REFUSAL`: Condition: JSON structure and key set are valid, and any field fails closed-identifier admission (`RelayerSettingsSchemaVersion`, `TlsKeyExchangeGroupIdentifier`, `Caip2ChainNamespace`, `SponsorshipEnvelopeFormDescriptor`, `QuotaAllowanceFormDescriptor`, `IntentActionKind`, `SettlementTierIdentifier`), lowercase `128`-char hex decoding for `pinned_mldsa87_key_commitment_hex`, `RelayerEndpointUrl::try_new`, `TlsProfileDescriptor::try_new`, `RelayerLiabilityCeilings::try_new`, `RelayerRetryBackoffPolicy::try_new`, or `RelayerSubmissionSettings::try_new`.
//!   Decision: propagates the exact pre-fold configuration refusal without side effects (`XA-01`, `LC-10`, `LC-13`, `LC07`, `RO-01`, `RO-02`, `XA-11`, `X33`).
//!   Dependency: `RelayerSettingsSchemaVersion::try_from_name`, `RelayerEndpointUrl::try_new`, `TlsProfileDescriptor::try_new`, `RelayerLiabilityCeilings::try_new`, `RelayerRetryBackoffPolicy::try_new`, `RelayerSubmissionSettings::try_new`, and upstream `try_from_name` admissions.
//!   Outcome: returns `Err(RelayerSubmissionSettingsError)`.
//! - `BRANCH-ADMIT-JSON-VALID`: Condition: `payload.document` passes pre-parse bounds, strict key-set validation, explicit default filling for omitted optional fields, hex decoding, URL validation, `PinnedMlDsa87Channel` `TlsProfileDescriptor::try_new` + `decode_receipt`, `RelayerLiabilityCeilings::try_new`, `RelayerRetryBackoffPolicy::try_new`, and `RelayerSubmissionSettings::try_new`.
//!   Decision: admits the narrowed, validated, data-only `RelayerSubmissionSettings` ahead of the composition-root DAG fold.
//!   Dependency: `RelayerEndpointUrl::try_new`, `TlsProfileDescriptor::try_new`, `RelayerLiabilityCeilings::try_new`, `RelayerRetryBackoffPolicy::try_new`, and `RelayerSubmissionSettings::try_new`.
//!   Outcome: returns `Ok(RelayerSubmissionSettings)`.

mod bounds;
mod error_fmt;
mod identifiers;
mod interface;
mod interface_error;
mod json_admission;
#[cfg(any(test, feature = "test-support"))]
mod mock;
#[cfg(any(test, feature = "test-support"))]
mod mock_proptest;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_json_admission;
#[cfg(test)]
mod test_settings_try_new;
#[cfg(test)]
mod test_url_and_bounds;
mod url;

use std::collections::BTreeSet;

use protocol_products::deployment_identity::SettlementTierIdentifier;
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainNamespace, IntentActionKind, MAX_INTENT_CALL_PAYLOAD_BYTES,
    MIN_INTENT_CALL_PAYLOAD_BYTES,
};
use protocol_products::key_commitment::{
    ReplayKeyingModeIdentifier, TlsProfileDescriptor, TlsProfileDescriptorFormDescriptor,
    TlsProfileDescriptorReceiptParams,
};
use submission_port::declaration::{
    MAX_QUOTA_ALLOWED_ACTIONS, QuotaAllowanceFormDescriptor, SponsorshipEnvelopeFormDescriptor,
    SubmissionFundingMode, SubmissionPaymentClassForm, is_action_sponsorable_on_free_path,
};

pub use interface::*;
pub use json_admission::{
    admit_relayer_submission_settings, admit_relayer_submission_settings_bytes,
};
#[cfg(any(test, feature = "test-support"))]
pub use mock::*;
#[cfg(any(test, feature = "test-support"))]
pub use mock_proptest::*;

impl RelayerSubmissionSettings {
    /// Validates and constructs an immutable, strictly data-only [`RelayerSubmissionSettings`].
    pub fn try_new(
        params: RelayerSubmissionSettingsConstructorParams,
    ) -> RelayerSettingsAdmissionReturn {
        let actual_form = params.tls_profile.form_descriptor();
        if actual_form != TlsProfileDescriptorFormDescriptor::PinnedMlDsa87Channel {
            return Err(
                RelayerSubmissionSettingsError::TlsProfileRequiresPinnedMlDsa87Channel {
                    actual_form,
                },
            );
        }
        params
            .tls_profile
            .decode_receipt(TlsProfileDescriptorReceiptParams {
                accepted_form: TlsProfileDescriptorFormDescriptor::PinnedMlDsa87Channel,
            })
            .map_err(RelayerSubmissionSettingsError::KeyCommitment)?;

        if params.accepted_chain_namespaces.is_empty() {
            return Err(RelayerSubmissionSettingsError::EmptyAcceptedChainNamespaces);
        }
        if params.accepted_sponsorship_envelope_forms.is_empty() {
            return Err(RelayerSubmissionSettingsError::EmptyAcceptedSponsorshipEnvelopeForms);
        }
        let sponsorship_namespaces: BTreeSet<Caip2ChainNamespace> = params
            .accepted_sponsorship_envelope_forms
            .iter()
            .map(|form| form.caip2_namespace())
            .collect();
        if sponsorship_namespaces != params.accepted_chain_namespaces {
            return Err(RelayerSubmissionSettingsError::SponsorshipNamespaceSetMismatch);
        }
        let accepts_chain_pq = params
            .accepted_chain_namespaces
            .contains(&Caip2ChainNamespace::ChainPq);
        if accepts_chain_pq && params.accepted_quota_allowance_forms.is_empty() {
            return Err(RelayerSubmissionSettingsError::MissingQuotaAllowanceFormsForChainPq);
        }
        if !accepts_chain_pq && !params.accepted_quota_allowance_forms.is_empty() {
            return Err(
                RelayerSubmissionSettingsError::UnexpectedQuotaAllowanceFormsWithoutChainPq,
            );
        }
        if params.accepted_actions.is_empty() {
            return Err(RelayerSubmissionSettingsError::EmptyAcceptedActions);
        }
        if params.accepted_actions.len() > MAX_QUOTA_ALLOWED_ACTIONS {
            return Err(
                RelayerSubmissionSettingsError::AcceptedActionCountExceedsMaximum {
                    actual_count: params.accepted_actions.len(),
                    max_count: MAX_QUOTA_ALLOWED_ACTIONS,
                },
            );
        }
        for &action_kind in &params.accepted_actions {
            if !is_action_sponsorable_on_free_path(action_kind) {
                return Err(RelayerSubmissionSettingsError::UnsponsorableActionRefused {
                    action_kind,
                });
            }
        }
        if params.supported_confirmation_tiers.is_empty() {
            return Err(RelayerSubmissionSettingsError::EmptySupportedConfirmationTiers);
        }
        if !(MIN_INTENT_CALL_PAYLOAD_BYTES..=MAX_INTENT_CALL_PAYLOAD_BYTES)
            .contains(&params.max_call_payload_bytes)
        {
            return Err(
                RelayerSubmissionSettingsError::CallPayloadBoundOutOfBounds {
                    actual_bytes: params.max_call_payload_bytes,
                    min_bytes: MIN_INTENT_CALL_PAYLOAD_BYTES,
                    max_bytes: MAX_INTENT_CALL_PAYLOAD_BYTES,
                },
            );
        }
        if !(MIN_RELAYER_RESPONSE_BODY_BYTES..=MAX_RELAYER_RESPONSE_BODY_BYTES)
            .contains(&params.max_response_body_bytes)
        {
            return Err(
                RelayerSubmissionSettingsError::ResponseBodyBoundOutOfBounds {
                    actual_bytes: params.max_response_body_bytes,
                    min_bytes: MIN_RELAYER_RESPONSE_BODY_BYTES,
                    max_bytes: MAX_RELAYER_RESPONSE_BODY_BYTES,
                },
            );
        }

        Ok(Self {
            schema_version: params.schema_version,
            endpoint_url: params.endpoint_url,
            tls_profile: params.tls_profile,
            accepted_chain_namespaces: params.accepted_chain_namespaces,
            accepted_sponsorship_envelope_forms: params.accepted_sponsorship_envelope_forms,
            accepted_quota_allowance_forms: params.accepted_quota_allowance_forms,
            accepted_actions: params.accepted_actions,
            supported_confirmation_tiers: params.supported_confirmation_tiers,
            liability_ceilings: params.liability_ceilings,
            retry_backoff: params.retry_backoff,
            max_call_payload_bytes: params.max_call_payload_bytes,
            max_response_body_bytes: params.max_response_body_bytes,
        })
    }

    /// Returns the admitted settings schema version.
    pub const fn schema_version(&self) -> RelayerSettingsSchemaVersion {
        self.schema_version
    }

    /// Returns the normalized `https://` relayer endpoint URL.
    pub fn endpoint_url(&self) -> &RelayerEndpointUrl {
        &self.endpoint_url
    }

    /// Returns the receipt-verified `0-RTT`-rejecting `XA-11` TLS 1.3 profile descriptor.
    pub fn tls_profile(&self) -> &TlsProfileDescriptor {
        &self.tls_profile
    }

    /// Returns the non-empty set of admitted `CAIP-2` chain namespaces.
    pub fn accepted_chain_namespaces(&self) -> &BTreeSet<Caip2ChainNamespace> {
        &self.accepted_chain_namespaces
    }

    /// Returns the non-empty set of admitted sponsorship envelope form descriptors.
    pub fn accepted_sponsorship_envelope_forms(
        &self,
    ) -> &BTreeSet<SponsorshipEnvelopeFormDescriptor> {
        &self.accepted_sponsorship_envelope_forms
    }

    /// Returns the admitted `LC07` quota allowance form descriptors.
    pub fn accepted_quota_allowance_forms(&self) -> &BTreeSet<QuotaAllowanceFormDescriptor> {
        &self.accepted_quota_allowance_forms
    }

    /// Returns the non-empty set of admitted free-path sponsorable actions.
    pub fn accepted_actions(&self) -> &BTreeSet<IntentActionKind> {
        &self.accepted_actions
    }

    /// Returns the non-empty set of supported settlement confirmation tiers.
    pub fn supported_confirmation_tiers(&self) -> &BTreeSet<SettlementTierIdentifier> {
        &self.supported_confirmation_tiers
    }

    /// Returns the validated `LC-10` / `LC07` sponsorship liability ceilings.
    pub const fn liability_ceilings(&self) -> RelayerLiabilityCeilings {
        self.liability_ceilings
    }

    /// Returns the validated operational deadline and exponential retry-backoff policy.
    pub const fn retry_backoff(&self) -> RelayerRetryBackoffPolicy {
        self.retry_backoff
    }

    /// Returns the validated maximum signed-intent call payload byte ceiling.
    pub const fn max_call_payload_bytes(&self) -> usize {
        self.max_call_payload_bytes
    }

    /// Returns the validated maximum relayer HTTP/JSON-RPC response body byte ceiling.
    pub const fn max_response_body_bytes(&self) -> usize {
        self.max_response_body_bytes
    }

    /// Fixed-policy projection: sponsored relayer submission (`RO-01`).
    pub const fn funding_mode(&self) -> SubmissionFundingMode {
        SubmissionFundingMode::Sponsored
    }

    /// Fixed-policy projection: zero-priced free-path sponsorship (`RO-02`).
    pub const fn payment_class(&self) -> SubmissionPaymentClassForm {
        SubmissionPaymentClassForm::ZeroPricedFreePath
    }

    /// Fixed-policy projection: explicit monotonic `IntentNonce` replay keying (`X33`).
    pub const fn replay_keying_mode(&self) -> ReplayKeyingModeIdentifier {
        ReplayKeyingModeIdentifier::IntentCounter
    }
}
