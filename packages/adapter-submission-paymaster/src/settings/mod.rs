//! Bounded data-only pre-fold configuration admission for `adapter-submission-paymaster` (`SubmissionIdentifier::Paymaster`, `SubmissionFundingMode::Sponsored`) over [`protocol_products::deployment_identity`], [`protocol_products::key_commitment`], [`protocol_products::intent_and_voucher_forms`], and [`submission_port::declaration`].
//!
//! This leaf folder of `adapter-submission-paymaster` has zero process-boundary, HTTP client, or TLS runtime dependencies and exposes zero vendor HTTP or TLS crate types on its public surface.
//! It narrows untrusted JSON configuration documents (`&[u8]` and `&serde_json::Value`) ahead of the pre-fold DAG fold, enforcing a pre-parse byte ceiling (`XA-01`), additive `schema_version` admission, unknown-key refusal, data-only `https://` paymaster/bundler endpoint URL validation (`RO-01`), and `0-RTT`-rejecting `XA-11` TLS 1.3 profile admission via `TlsProfileDescriptor` from [`protocol_products::key_commitment`].
//! It further enforces `CAIP-2` chain-namespace alignment across `Base` `ERC-4337` and `Chain_PQ` `LC07`, free-path-only `RO-02` policy refusing nonzero paid sponsorship and `IntentActionKind::Lock`, explicit `IntentCounter` replay keying (`X33`), checked-arithmetic `LC-10` liability ceilings, bounded call deadlines, and bounded exponential retry backoff, returning a distinct pre-fold configuration refusal (`PaymasterSettingsConfigurationRefusal`) on every violation.
//!
//! Requirements:
//! - `LC-10`
//! - `LC-13`
//! - `LC07`
//! - `RO-01`
//! - `RO-02`
//! - `X33`
//! - `XA-01`
//! - `XA-11`
//!
//! Architectural surface and owned types (strictly data-only, zero production `Default` implementations, and zero shared prefix or suffix across any closed enum's variants):
//! - Reused width and operational ceiling constants from [`protocol_products::deployment_identity`], [`protocol_products::intent_and_voucher_forms`], and [`submission_port::declaration`]:
//!   - `BYTES64_IDENTIFIER_BYTES` (`64`, pinned `ML-DSA-87` peer key-commitment byte width).
//!   - `MIN_INTENT_CALL_PAYLOAD_BYTES` (`1`) and `MAX_INTENT_CALL_PAYLOAD_BYTES` (`1_572_864`, matching `Chain_PQ`'s `1.5 MiB` `txMaxSize`).
//!   - `MIN_SUBMISSION_DEADLINE_MILLIS` (`100`) and `MAX_SUBMISSION_DEADLINE_MILLIS` (`300_000`).
//!   - `MIN_SPONSOR_UNITS` (`1`), `MAX_SPONSOR_UNITS` (`1_000_000_000_000_u64`), `MIN_QUOTA_ALLOWANCE_UNITS` (`1`), `MAX_QUOTA_ALLOWANCE_UNITS` (`100_000_000_000_000_u64`), `MIN_QUOTA_PERIOD_DURATION_SECONDS` (`1`), `MAX_QUOTA_PERIOD_DURATION_SECONDS` (`31_536_000_u64`), and `MAX_QUOTA_ALLOWED_ACTIONS` (`25`).
//! - Owned document, endpoint, response, liability, deadline, and backoff constants:
//!   - Pre-parse JSON document bound: `MAX_SETTINGS_DOCUMENT_BYTES` (`16_384`, `16 KiB` pre-parse ceiling bounding untrusted configuration bytes ahead of `serde_json::from_slice`, `XA-01`).
//!   - Data-only HTTPS endpoint URL bounds: `MIN_ENDPOINT_URL_BYTES` (`9`, shortest `"https://a"`) and `MAX_ENDPOINT_URL_BYTES` (`2_048`, bounding endpoint URLs without arbitrary truncation), `MAX_ENDPOINT_HOST_BYTES` (`253`, RFC 1035 DNS name ceiling), `DEFAULT_HTTPS_PORT` (`443`), and `PINNED_KEY_COMMITMENT_HEX_BYTES` (`128`, exact `2 * BYTES64_IDENTIFIER_BYTES` lowercase hex length for an optional pinned `ML-DSA-87` server key commitment).
//!   - Chain, payload, and wire-response bounds and defaults: `MAX_ADMITTED_CHAIN_IDS` (`16`, bounding configured `CAIP-2` networks per adapter instance), `DEFAULT_MAX_CALL_PAYLOAD_BYTES` (`MAX_INTENT_CALL_PAYLOAD_BYTES`), `MIN_WIRE_RESPONSE_BYTES` (`1_024`, `1 KiB` floor sufficient for JSON-RPC error/receipt envelopes), `MAX_WIRE_RESPONSE_BYTES` (`2_097_152`, `2 MiB` ceiling bounding untrusted remote paymaster/bundler response reads, `XA-01`), and `DEFAULT_MAX_WIRE_RESPONSE_BYTES` (`262_144`, `256 KiB`).
//!   - `LC-10` checked-arithmetic liability defaults and ceilings: `DEFAULT_MAX_SPONSOR_UNITS_PER_INTENT` (`10_000_000_u64`), `DEFAULT_MAX_SPONSOR_UNITS_PER_IDENTITY_WINDOW` (`100_000_000_u64`), `DEFAULT_MAX_GLOBAL_SPONSOR_UNITS_PER_WINDOW` (`10_000_000_000_u64`), `DEFAULT_LIABILITY_WINDOW_SECONDS` (`86_400_u64`, `24`-hour accounting window), `MAX_SPONSORED_INTENTS_PER_IDENTITY_WINDOW` (`10_000_u32`), and `DEFAULT_MAX_SPONSORED_INTENTS_PER_IDENTITY_WINDOW` (`64_u32`).
//!   - Deadline and exponential backoff bounds and defaults: `DEFAULT_CALL_DEADLINE_MILLIS` (`15_000_u64`), `MAX_RETRY_ATTEMPTS` (`8_u8`), `DEFAULT_MAX_RETRY_ATTEMPTS` (`3_u8`), `MIN_INITIAL_BACKOFF_MILLIS` (`50_u64`), `MAX_INITIAL_BACKOFF_MILLIS` (`30_000_u64`), `DEFAULT_INITIAL_BACKOFF_MILLIS` (`250_u64`), `MAX_BACKOFF_MILLIS` (`60_000_u64`), and `DEFAULT_MAX_BACKOFF_MILLIS` (`4_000_u64`).
//! - Closed identifiers (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`), each exposing `ALL` in strictly ascending `Ord` and nonzero `u8` `wire_code` order (`0_u8` reserved and refused), total lowercase snake-case `const fn name(self) -> &'static str`, distinct nonzero `const fn wire_code(self) -> u8`, boundary text admission `try_from_name(name: &str)` (`TryFrom<&str>`), and boundary wire-code admission `try_from_wire_code(wire_code: u8)` (`TryFrom<u8>`) returning its named `<Identifier>AdmissionReturn` alias (`Result<<Identifier>, PaymasterSettingsConfigurationRefusal>`):
//!   - `PaymasterSettingsDomain` (`PaymasterSettingsDomainAdmissionReturn`; `Domain`, `SchemaVersion`, `SettingKey`; spellings `"domain"`, `"schema_version"`, `"setting_key"`, wire codes `1_u8..=3_u8`) typing unknown-spelling and unknown-wire-code refusals without storing closed-set names as raw text.
//!   - `PaymasterSettingsSchemaVersion` (`PaymasterSettingsSchemaVersionAdmissionReturn`; `V1`; spelling `"v1"`, wire code `1_u8`) identifying the admitted configuration document schema version.
//!   - `PaymasterSettingKey` (`PaymasterSettingKeyAdmissionReturn`; `SchemaVersion`, `EndpointUrl`, `AdmittedChainIds`, `AcceptedQuotaAllowanceForms`, `AcceptedActions`, `TlsFallbackFloorGroup`, `PinnedMlDsa87KeyCommitmentHex`, `ZeroRttEarlyDataEnabled`, `AllowNonzeroPaid`, `ReplayKeyingMode`, `MaxCallPayloadBytes`, `MaxWireResponseBytes`, `MaxSponsorUnitsPerIntent`, `MaxSponsorUnitsPerIdentityWindow`, `MaxGlobalSponsorUnitsPerWindow`, `LiabilityWindowSeconds`, `MaxSponsoredIntentsPerIdentityWindow`, `CallDeadlineMillis`, `MaxRetryAttempts`, `InitialBackoffMillis`, `MaxBackoffMillis`; canonical lowercase snake-case JSON field names, wire codes `1_u8..=21_u8`).
//!     Explicitly includes policy-guard keys `ZeroRttEarlyDataEnabled`, `AllowNonzeroPaid`, and `ReplayKeyingMode` so an untrusted document attempting to enable `0-RTT`, enable nonzero paid sponsorship, or select non-`IntentCounter` replay keying produces a specific policy refusal rather than a generic unknown-key error.
//! - Validated data-only value objects (`Clone`, `Debug`, `PartialEq`, `Eq`, `Hash`), each keeping validated state in private fields and constructed exclusively via `try_new` returning its named `*AdmissionReturn` alias (`Result<..., PaymasterSettingsConfigurationRefusal>`):
//!   - `PaymasterEndpointUrl` (`PaymasterEndpointUrlConstructorParams { pub raw_url: String }`, `PaymasterEndpointUrlAdmissionReturn`):
//!     Strictly data-only parsed HTTPS endpoint URL (`normalized_url: String`, `host: String`, `port: u16`, `path: String`) exposing `as_str(&self) -> &str`, `host(&self) -> &str`, `const fn port(&self) -> u16`, `path(&self) -> &str`, and `Display`.
//!     Enforces `MIN_ENDPOINT_URL_BYTES..=MAX_ENDPOINT_URL_BYTES`, mandatory lowercase `"https://"` scheme (`XA-11`), refusal of whitespace, ASCII control bytes, userinfo `'@'`, query `'?'`, and fragment `'#'`, valid RFC-compatible DNS host or bracketed IPv6 literal (`1..=MAX_ENDPOINT_HOST_BYTES`), optional decimal port in `1..=65_535` (defaulting to `DEFAULT_HTTPS_PORT` `443`), and optional slash-prefixed path containing zero `".."` segments.
//!   - `PaymasterLiabilityBounds` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `Hash`; `PaymasterLiabilityBoundsConstructorParams { pub max_sponsor_units_per_intent: u64, pub max_sponsor_units_per_identity_window: u64, pub max_global_sponsor_units_per_window: u64, pub liability_window_seconds: u64, pub max_sponsored_intents_per_identity_window: u32 }`, `PaymasterLiabilityBoundsAdmissionReturn`):
//!     Enforces `MIN_SPONSOR_UNITS..=MAX_SPONSOR_UNITS` on `max_sponsor_units_per_intent`, `MIN_SPONSOR_UNITS..=MAX_QUOTA_ALLOWANCE_UNITS` on per-identity and global window ceilings, monotonic hierarchy `max_sponsor_units_per_intent <= max_sponsor_units_per_identity_window <= max_global_sponsor_units_per_window`, `MIN_QUOTA_PERIOD_DURATION_SECONDS..=MAX_QUOTA_PERIOD_DURATION_SECONDS` on `liability_window_seconds`, `1..=MAX_SPONSORED_INTENTS_PER_IDENTITY_WINDOW` on `max_sponsored_intents_per_identity_window`, and checked multiplication `u64::from(max_sponsored_intents_per_identity_window).checked_mul(max_sponsor_units_per_intent)` (`LC-10`).
//!     Exposes `const fn` accessors for every field plus `const fn max_nominal_identity_exposure_units(self) -> u64` returning the pre-checked product.
//!   - `PaymasterRetryBackoffPolicy` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `Hash`; `PaymasterRetryBackoffPolicyConstructorParams { pub call_deadline_millis: u64, pub max_retry_attempts: u8, pub initial_backoff_millis: u64, pub max_backoff_millis: u64 }`, `PaymasterRetryBackoffPolicyAdmissionReturn`):
//!     Enforces `MIN_SUBMISSION_DEADLINE_MILLIS..=MAX_SUBMISSION_DEADLINE_MILLIS`, `max_retry_attempts <= MAX_RETRY_ATTEMPTS`, `MIN_INITIAL_BACKOFF_MILLIS..=MAX_INITIAL_BACKOFF_MILLIS`, `MIN_INITIAL_BACKOFF_MILLIS..=MAX_BACKOFF_MILLIS`, `initial_backoff_millis <= max_backoff_millis`, and `max_backoff_millis <= call_deadline_millis`.
//!     Exposes `const fn` accessors and `const fn backoff_delay_millis_for_attempt(self, retry_index: u8) -> Option<u64>` computing bounded exponential delay `min(initial_backoff_millis * 2^retry_index, max_backoff_millis)` via checked shift and checked multiply (capping at `max_backoff_millis` on shift/multiply overflow, returning `None` when `retry_index >= max_retry_attempts`).
//!   - `PaymasterSubmissionSettings` (`Clone`, `Debug`, `PartialEq`, `Eq`; `PaymasterSubmissionSettingsConstructorParams`, `PaymasterSettingsAdmissionReturn`):
//!     Holds validated private `schema_version: PaymasterSettingsSchemaVersion`, `endpoint_url: PaymasterEndpointUrl`, `tls_profile: TlsProfileDescriptor`, `admitted_chain_ids: BTreeSet<Caip2ChainId>`, `accepted_chain_namespaces: BTreeSet<Caip2ChainNamespace>`, `accepted_signed_intent_forms: BTreeSet<SignedIntentFormDescriptor>`, `accepted_sponsorship_envelope_forms: BTreeSet<SponsorshipEnvelopeFormDescriptor>`, `accepted_quota_allowance_forms: BTreeSet<QuotaAllowanceFormDescriptor>`, `accepted_actions: BTreeSet<IntentActionKind>`, `max_call_payload_bytes: usize`, `max_wire_response_bytes: usize`, `liability_bounds: PaymasterLiabilityBounds`, and `retry_backoff: PaymasterRetryBackoffPolicy`.
//!     Exposes borrow/copy accessors for every field, `const fn identifier(&self) -> SubmissionIdentifier` (`SubmissionIdentifier::Paymaster`), `const fn funding_mode(&self) -> SubmissionFundingMode` (`SubmissionFundingMode::Sponsored`), `const fn payment_class(&self) -> SubmissionPaymentClassForm` (`SubmissionPaymentClassForm::ZeroPricedFreePath`), and `const fn replay_keying_mode(&self) -> ReplayKeyingModeIdentifier` (`ReplayKeyingModeIdentifier::IntentCounter`).
//! - Standalone boundary admission entrypoints:
//!   - `admit_paymaster_settings_from_bytes(raw_json: &[u8]) -> PaymasterSettingsAdmissionReturn` (type alias `AdmitPaymasterSettingsFromBytesFn`): enforces `1..=MAX_SETTINGS_DOCUMENT_BYTES`, parses JSON into `serde_json::Value`, and delegates to `admit_paymaster_settings_from_value`.
//!   - `admit_paymaster_settings_from_value(document: &serde_json::Value) -> PaymasterSettingsAdmissionReturn` (type alias `AdmitPaymasterSettingsFromValueFn`): narrows untrusted `serde_json::Value` object, enforces closed key set via `PaymasterSettingKey::try_from_name`, validates `schema_version`, required `endpoint_url` and `admitted_chain_ids`, and policy guards (`zero_rtt_early_data_enabled == false`, `allow_nonzero_paid == false`, `replay_keying_mode == "intent_counter"`).
//!     Applies declared defaults for omitted optional fields: `tls_fallback_floor_group` (`TlsKeyExchangeGroupIdentifier::X25519MlKem768`), `pinned_mldsa87_key_commitment_hex` (`PinnedMlDsa87Channel` when present; `WebPkiBrowserEndpoint` when omitted), `accepted_quota_allowance_forms` (`QuotaAllowanceFormDescriptor::ALL` when `ChainPq` is admitted; empty when only `Eip155` is admitted), `accepted_actions` (all `25` sponsorable `IntentActionKind` variants excluding `Lock`), payload/response bounds, `LC-10` liability bounds, and deadline/backoff bounds, then delegates to `PaymasterSubmissionSettings::try_new`.
//! - Distinct pre-fold configuration refusal `PaymasterSettingsConfigurationRefusal` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`, zero `Arc`/`Rc`, zero raw secret bytes, separate from `SubmissionError`, `PaymasterSubmissionError`, `CompositionRefusal`, and runtime `ValueRefusal`, delegating `Error::source` solely to `KeyCommitment(KeyCommitmentError)`, `IntentAndVoucherForms(IntentAndVoucherFormsError)`, and `SubmissionDeclaration(SubmissionDeclarationError)`):
//!   - Callee-error and JSON-intake variants: `KeyCommitment(KeyCommitmentError)`, `IntentAndVoucherForms(IntentAndVoucherFormsError)`, `SubmissionDeclaration(SubmissionDeclarationError)`, `EmptyDocument`, `DocumentExceedsMaxBytes { actual_bytes: usize, max_bytes: usize }`, `InvalidJsonSyntax { byte_length: usize }`, `RootNotJsonObject`, `UnknownSettingKey { unrecognized_key: String }`, `MissingRequiredField { field: PaymasterSettingKey }`, `InvalidFieldType { field: PaymasterSettingKey }`, `UnknownIdentifierName { domain: PaymasterSettingsDomain, unrecognized_name: String }`, `UnknownWireCode { domain: PaymasterSettingsDomain, wire_code: u8 }`, and `UnsupportedSchemaVersion { unrecognized_version: String }`.
//!   - Endpoint URL and `XA-11` TLS variants: `EndpointUrlLengthOutOfBounds { actual_bytes: usize, min_bytes: usize, max_bytes: usize }`, `EndpointUrlRequiresHttpsScheme`, `EndpointUrlContainsForbiddenComponent`, `EndpointUrlInvalidHost`, `EndpointUrlInvalidPort`, `EndpointUrlInvalidPath`, `ZeroRttForbidden`, and `InvalidPinnedKeyCommitmentHex { byte_length: usize }`.
//!   - Chain, sponsorship, quota, and `RO-02`/`X33` policy variants: `EmptyAdmittedChainIds`, `AdmittedChainIdsExceedMaximum { actual_count: usize, max_count: usize }`, `MissingQuotaFormsForChainPq`, `UnexpectedQuotaFormsWithoutChainPq`, `EmptyAcceptedActions`, `AcceptedActionsExceedMaximum { actual_count: usize, max_count: usize }`, `UnsponsorableActionRefused { action_kind: IntentActionKind }`, `NonzeroPaidSponsorshipForbidden`, and `InvalidReplayKeyingMode { actual_mode: ReplayKeyingModeIdentifier }`.
//!   - Payload, response, and `LC-10` liability variants: `CallPayloadBoundOutOfBounds { actual_bytes: usize, min_bytes: usize, max_bytes: usize }`, `WireResponseBoundOutOfBounds { actual_bytes: usize, min_bytes: usize, max_bytes: usize }`, `SponsorUnitsOutOfBounds { field: PaymasterSettingKey, actual_units: u64, min_units: u64, max_units: u64 }`, `IdentityWindowLimitBelowIntentLimit { intent_limit_units: u64, identity_window_limit_units: u64 }`, `GlobalWindowLimitBelowIdentityLimit { identity_window_limit_units: u64, global_window_limit_units: u64 }`, `LiabilityWindowDurationOutOfBounds { actual_seconds: u64, min_seconds: u64, max_seconds: u64 }`, `MaxIntentsPerIdentityWindowOutOfBounds { actual_count: u32, min_count: u32, max_count: u32 }`, and `LiabilityExposureOverflow { max_intents: u32, max_units_per_intent: u64 }`.
//!   - Deadline and retry-backoff variants: `CallDeadlineOutOfBounds { actual_millis: u64, min_millis: u64, max_millis: u64 }`, `MaxRetryAttemptsOutOfBounds { actual_attempts: u8, max_attempts: u8 }`, `InitialBackoffOutOfBounds { actual_millis: u64, min_millis: u64, max_millis: u64 }`, `MaxBackoffOutOfBounds { actual_millis: u64, min_millis: u64, max_millis: u64 }`, `MaxBackoffBelowInitialBackoff { initial_millis: u64, max_millis: u64 }`, and `MaxBackoffExceedsCallDeadline { max_backoff_millis: u64, call_deadline_millis: u64 }`.
//! - Behind `#[cfg(any(test, feature = "test-support"))]`:
//!   - Owned-object `<Type>Overrides` and `build_<type>` builders for `PaymasterEndpointUrlConstructorParams`, `PaymasterEndpointUrl`, `PaymasterLiabilityBoundsConstructorParams`, `PaymasterLiabilityBounds`, `PaymasterRetryBackoffPolicyConstructorParams`, `PaymasterRetryBackoffPolicy`, `PaymasterSubmissionSettingsConstructorParams`, `PaymasterSubmissionSettings`, and `PaymasterSettingsFuzzRegressionCase`.
//!   - Standalone function mocks `mock_admit_paymaster_settings_from_bytes` (`AdmitPaymasterSettingsFromBytesFn`) and `mock_admit_paymaster_settings_from_value` (`AdmitPaymasterSettingsFromValueFn`).
//!   - Named `proptest` strategy return aliases (`PaymasterSettingsBytesStrategy = BoxedStrategy<Vec<u8>>`, `PaymasterSubmissionSettingsStrategy = BoxedStrategy<PaymasterSubmissionSettings>`), plus seeded valid-settings generators (`arb_paymaster_submission_settings_json`, `arb_paymaster_submission_settings`) covering `Eip155`-only, `ChainPq`-only, and dual-chain configurations with both `WebPkiBrowserEndpoint` and `PinnedMlDsa87Channel` profiles.
//!   - Shrinking malformed-settings generator `arb_malformed_paymaster_settings_bytes` exercising pre-parse over-size documents, invalid JSON, non-object roots, unknown keys, unsupported schema versions, non-HTTPS/malformed URLs, `0-RTT`-enabled profiles, `IntentActionKind::Lock`, nonzero-paid flags, non-`IntentCounter` replay modes, out-of-bounds/overflowing `LC-10` liability ceilings, and out-of-bounds deadlines/backoffs.
//! - Coverage-guided fuzz target `fuzz/fuzz_targets/settings.rs` in `packages/adapter-submission-paymaster/fuzz` exercising only the public and `test-support` surface across `admit_paymaster_settings_from_bytes`, `PaymasterEndpointUrl::try_new`, and closed identifier `try_from_name` / `try_from_wire_code` boundary admissions, seeded from `arb_malformed_paymaster_settings_bytes` with reduced failing inputs persisted as `PaymasterSettingsFuzzRegressionCase` fixtures replayed by the unit tests (`XA-01`).
//!
//! Branches (`PaymasterSettingsDomain`, `PaymasterSettingsSchemaVersion`, and `PaymasterSettingKey` `ALL`, `Ord`, `name`, `wire_code`, `try_from_name`, `try_from_wire_code`):
//! - `BRANCH-IDENTIFIER-SPELLING-AND-WIRE-CODE`: Condition: any closed variant of `PaymasterSettingsDomain`, `PaymasterSettingsSchemaVersion`, or `PaymasterSettingKey` is queried via `name(self)`, `wire_code(self)`, or `Ord::cmp` across `ALL`.
//!   Decision: exhaustive `match` maps each variant to its distinct static lowercase snake-case `&'static str` spelling and distinct nonzero `u8` wire code in strictly ascending `ALL` and `Ord` order (`0_u8` reserved).
//!   Dependency: none.
//!   Outcome: returns the exact `&'static str`, nonzero `u8`, or canonical `Ordering`.
//! - `BRANCH-IDENTIFIER-ADMIT-KNOWN`: Condition: boundary text `name` or byte `wire_code` matches a declared variant in the target identifier's `ALL` slice.
//!   Decision: total scan or exhaustive wire-code match selects the owning variant.
//!   Dependency: `<Identifier>::name` or `<Identifier>::wire_code`.
//!   Outcome: returns `Ok(variant)`.
//! - `BRANCH-IDENTIFIER-REFUSE-UNKNOWN`: Condition: boundary text `name` or byte `wire_code` matches no declared variant in the target identifier's `ALL` slice (including `0_u8` or unknown JSON keys).
//!   Decision: boundary admission fails closed.
//!   Dependency: `<Identifier>::name` or `<Identifier>::wire_code`.
//!   Outcome: returns `Err(PaymasterSettingsConfigurationRefusal::UnknownIdentifierName { domain, unrecognized_name })` or `Err(PaymasterSettingsConfigurationRefusal::UnknownWireCode { domain, wire_code })`.
//!
//! Branches (`PaymasterEndpointUrl::try_new`):
//! - `BRANCH-ENDPOINT-URL-LENGTH-OUT-OF-BOUNDS`: Condition: `params.raw_url.len()` is below `MIN_ENDPOINT_URL_BYTES` (`9`) or above `MAX_ENDPOINT_URL_BYTES` (`2_048`).
//!   Decision: refuses empty, truncated, or over-length endpoint URL ahead of structural parsing (`XA-01`).
//!   Dependency: none.
//!   Outcome: returns `Err(PaymasterSettingsConfigurationRefusal::EndpointUrlLengthOutOfBounds { actual_bytes, min_bytes: MIN_ENDPOINT_URL_BYTES, max_bytes: MAX_ENDPOINT_URL_BYTES })`.
//! - `BRANCH-ENDPOINT-URL-NON-HTTPS-REFUSAL`: Condition: `params.raw_url` lies within length bounds and does not begin with lowercase `"https://"`.
//!   Decision: refuses plaintext `http://`, uppercase/mixed-case non-canonical schemes, or non-HTTP schemes so `XA-11` TLS 1.3 transport is mandatory.
//!   Dependency: none.
//!   Outcome: returns `Err(PaymasterSettingsConfigurationRefusal::EndpointUrlRequiresHttpsScheme)`.
//! - `BRANCH-ENDPOINT-URL-FORBIDDEN-COMPONENT-REFUSAL`: Condition: `params.raw_url` begins with `"https://"` and contains ASCII control bytes, whitespace, `'@'` userinfo, `'?'` query string, or `'#'` fragment.
//!   Decision: refuses embedded credentials, query parameters, fragments, or control characters at the configuration boundary (`XA-01`, `RO-01`).
//!   Dependency: none.
//!   Outcome: returns `Err(PaymasterSettingsConfigurationRefusal::EndpointUrlContainsForbiddenComponent)`.
//! - `BRANCH-ENDPOINT-URL-INVALID-HOST-OR-PORT-REFUSAL`: Condition: authority segment after `"https://"` has an empty, over-`MAX_ENDPOINT_HOST_BYTES`, or syntactically invalid DNS/bracketed-IPv6 host, or an explicit port that is empty, non-decimal, `0`, or exceeds `u16::MAX`.
//!   Decision: validates host and port strictly without external URL crates.
//!   Dependency: none.
//!   Outcome: returns `Err(PaymasterSettingsConfigurationRefusal::EndpointUrlInvalidHost)` or `Err(PaymasterSettingsConfigurationRefusal::EndpointUrlInvalidPort)`.
//! - `BRANCH-ENDPOINT-URL-INVALID-PATH-REFUSAL`: Condition: authority is valid and the path suffix contains invalid path characters or any `".."` traversal segment.
//!   Decision: refuses path-traversal or malformed path segments.
//!   Dependency: none.
//!   Outcome: returns `Err(PaymasterSettingsConfigurationRefusal::EndpointUrlInvalidPath)`.
//! - `BRANCH-ENDPOINT-URL-VALID`: Condition: `params.raw_url` satisfies length bounds, `"https://"` scheme, forbidden-component checks, valid host and port (`1..=65_535`, defaulting to `443`), and valid slash-prefixed or empty path.
//!   Decision: constructs data-only `PaymasterEndpointUrl` holding normalized URL, host, port, and path.
//!   Dependency: none.
//!   Outcome: returns `Ok(PaymasterEndpointUrl)`.
//!
//! Branches (`PaymasterLiabilityBounds::try_new`, `PaymasterLiabilityBounds::max_nominal_identity_exposure_units`):
//! - `BRANCH-LIABILITY-SPONSOR-UNITS-OUT-OF-BOUNDS`: Condition: `max_sponsor_units_per_intent` lies outside `MIN_SPONSOR_UNITS..=MAX_SPONSOR_UNITS`, or `max_sponsor_units_per_identity_window` or `max_global_sponsor_units_per_window` lies outside `MIN_SPONSOR_UNITS..=MAX_QUOTA_ALLOWANCE_UNITS`.
//!   Decision: refuses zero or unbounded sponsorship ceilings ahead of hierarchy checks (`LC-10`, `LC07`, `RO-01`).
//!   Dependency: none.
//!   Outcome: returns `Err(PaymasterSettingsConfigurationRefusal::SponsorUnitsOutOfBounds { field, actual_units, min_units, max_units })`.
//! - `BRANCH-LIABILITY-HIERARCHY-VIOLATION`: Condition: unit bounds are individually in range, and `max_sponsor_units_per_identity_window < max_sponsor_units_per_intent` or `max_global_sponsor_units_per_window < max_sponsor_units_per_identity_window`.
//!   Decision: enforces monotonic per-intent <= per-identity-window <= global-window `LC-10` budget hierarchy.
//!   Dependency: none.
//!   Outcome: returns `Err(PaymasterSettingsConfigurationRefusal::IdentityWindowLimitBelowIntentLimit { .. })` or `Err(PaymasterSettingsConfigurationRefusal::GlobalWindowLimitBelowIdentityLimit { .. })`.
//! - `BRANCH-LIABILITY-WINDOW-OR-INTENT-COUNT-OUT-OF-BOUNDS`: Condition: `liability_window_seconds` lies outside `MIN_QUOTA_PERIOD_DURATION_SECONDS..=MAX_QUOTA_PERIOD_DURATION_SECONDS`, or `max_sponsored_intents_per_identity_window` is `0` or exceeds `MAX_SPONSORED_INTENTS_PER_IDENTITY_WINDOW`.
//!   Decision: refuses unbounded window durations or intent-rate limits (`LC-10`).
//!   Dependency: none.
//!   Outcome: returns `Err(PaymasterSettingsConfigurationRefusal::LiabilityWindowDurationOutOfBounds { .. })` or `Err(PaymasterSettingsConfigurationRefusal::MaxIntentsPerIdentityWindowOutOfBounds { .. })`.
//! - `BRANCH-LIABILITY-EXPOSURE-OVERFLOW`: Condition: `u64::from(max_sponsored_intents_per_identity_window).checked_mul(max_sponsor_units_per_intent)` returns `None`.
//!   Decision: checked multiplication refuses overflowing nominal exposure accounting (`LC-10`).
//!   Dependency: `u64::checked_mul`.
//!   Outcome: returns `Err(PaymasterSettingsConfigurationRefusal::LiabilityExposureOverflow { max_intents, max_units_per_intent })`.
//! - `BRANCH-LIABILITY-BOUNDS-VALID`: Condition: all `LC-10` unit limits, monotonic hierarchy, window duration, intent count, and checked nominal-exposure multiplication succeed.
//!   Decision: constructs `PaymasterLiabilityBounds` storing validated ceilings and pre-checked nominal exposure.
//!   Dependency: `u64::checked_mul`.
//!   Outcome: returns `Ok(PaymasterLiabilityBounds)` whose `max_nominal_identity_exposure_units()` returns the exact checked product.
//!
//! Branches (`PaymasterRetryBackoffPolicy::try_new`, `PaymasterRetryBackoffPolicy::backoff_delay_millis_for_attempt`):
//! - `BRANCH-RETRY-DEADLINE-OR-ATTEMPTS-OUT-OF-BOUNDS`: Condition: `call_deadline_millis` lies outside `MIN_SUBMISSION_DEADLINE_MILLIS..=MAX_SUBMISSION_DEADLINE_MILLIS` (`100..=300_000`), or `max_retry_attempts > MAX_RETRY_ATTEMPTS` (`8`).
//!   Decision: enforces bounded process-boundary call deadline and retry ceiling (`XA-01`, `RO-01`).
//!   Dependency: none.
//!   Outcome: returns `Err(PaymasterSettingsConfigurationRefusal::CallDeadlineOutOfBounds { .. })` or `Err(PaymasterSettingsConfigurationRefusal::MaxRetryAttemptsOutOfBounds { .. })`.
//! - `BRANCH-RETRY-BACKOFF-OUT-OF-BOUNDS`: Condition: `initial_backoff_millis` lies outside `MIN_INITIAL_BACKOFF_MILLIS..=MAX_INITIAL_BACKOFF_MILLIS`, `max_backoff_millis` lies outside `MIN_INITIAL_BACKOFF_MILLIS..=MAX_BACKOFF_MILLIS`, `max_backoff_millis < initial_backoff_millis`, or `max_backoff_millis > call_deadline_millis`.
//!   Decision: refuses inverted or deadline-exceeding backoff ceilings.
//!   Dependency: none.
//!   Outcome: returns `Err(PaymasterSettingsConfigurationRefusal::InitialBackoffOutOfBounds { .. })`, `MaxBackoffOutOfBounds { .. }`, `MaxBackoffBelowInitialBackoff { .. }`, or `MaxBackoffExceedsCallDeadline { .. }`.
//! - `BRANCH-RETRY-POLICY-VALID`: Condition: deadline, retry count, initial backoff, and maximum backoff satisfy all bounds and ordering invariants.
//!   Decision: constructs `PaymasterRetryBackoffPolicy`.
//!   Dependency: none.
//!   Outcome: returns `Ok(PaymasterRetryBackoffPolicy)`.
//! - `BRANCH-RETRY-BACKOFF-EXHAUSTED`: Condition: `retry_index >= self.max_retry_attempts`.
//!   Decision: stops retry schedule at the configured retry ceiling.
//!   Dependency: none.
//!   Outcome: returns `None`.
//! - `BRANCH-RETRY-BACKOFF-COMPUTED`: Condition: `retry_index < self.max_retry_attempts`.
//!   Decision: computes `1_u64.checked_shl(u32::from(retry_index))` and `self.initial_backoff_millis.checked_mul(factor)` capped at `self.max_backoff_millis` (saturating to `self.max_backoff_millis` if shift or multiply overflows `u64`).
//!   Dependency: `u64::checked_shl` and `u64::checked_mul`.
//!   Outcome: returns `Some(delay_millis)` strictly within `self.initial_backoff_millis..=self.max_backoff_millis`.
//!
//! Branches (`PaymasterSubmissionSettings::try_new`):
//! - `BRANCH-SETTINGS-TLS-PROFILE-REFUSAL`: Condition: `params.tls_profile.decode_receipt(TlsProfileDescriptorReceiptParams { accepted_form: params.tls_profile.form_descriptor() })` fails (including `0-RTT` enabled, non-`0x11ED` primary group, classical ECDHE, `KyberDraft`, disabled `FIPS 203` `ek` check, or zero pinned `ML-DSA-87` commitment).
//!   Decision: delegates `XA-11` TLS 1.3 profile verification to `TlsProfileDescriptor::decode_receipt` from [`protocol_products::key_commitment`].
//!   Dependency: `TlsProfileDescriptor::decode_receipt`.
//!   Outcome: returns `Err(PaymasterSettingsConfigurationRefusal::KeyCommitment(error))` preserving `KeyCommitmentError` unchanged.
//! - `BRANCH-SETTINGS-CHAIN-SET-REFUSAL`: Condition: `params.admitted_chain_ids.is_empty()` or `params.admitted_chain_ids.len() > MAX_ADMITTED_CHAIN_IDS`.
//!   Decision: refuses empty or over-large `CAIP-2` chain set (`LC-13`, `LC07`).
//!   Dependency: none.
//!   Outcome: returns `Err(PaymasterSettingsConfigurationRefusal::EmptyAdmittedChainIds)` or `Err(PaymasterSettingsConfigurationRefusal::AdmittedChainIdsExceedMaximum { actual_count, max_count: MAX_ADMITTED_CHAIN_IDS })`.
//! - `BRANCH-SETTINGS-QUOTA-FORMS-NAMESPACE-REFUSAL`: Condition: `ChainPq` is present among `params.admitted_chain_ids` namespaces and `params.accepted_quota_allowance_forms.is_empty()`, or `ChainPq` is absent and `!params.accepted_quota_allowance_forms.is_empty()`.
//!   Decision: enforces `LC07` `QuotaAllowance` form declaration whenever `Chain_PQ` is admitted and refuses dead quota-form config on `Eip155`-only instances.
//!   Dependency: `Caip2ChainId::namespace` from [`protocol_products::intent_and_voucher_forms`].
//!   Outcome: returns `Err(PaymasterSettingsConfigurationRefusal::MissingQuotaFormsForChainPq)` or `Err(PaymasterSettingsConfigurationRefusal::UnexpectedQuotaFormsWithoutChainPq)`.
//! - `BRANCH-SETTINGS-ACTIONS-REFUSAL`: Condition: `params.accepted_actions.is_empty()`, `params.accepted_actions.len() > MAX_QUOTA_ALLOWED_ACTIONS`, or any action in `params.accepted_actions` fails `is_action_sponsorable_on_free_path` (`IntentActionKind::Lock`).
//!   Decision: enforces non-empty free-path action policy refusing paid-escrow `IntentActionKind::Lock` (`RO-02`, `LC-13`).
//!   Dependency: `is_action_sponsorable_on_free_path` from [`submission_port::declaration`].
//!   Outcome: returns `Err(PaymasterSettingsConfigurationRefusal::EmptyAcceptedActions)`, `AcceptedActionsExceedMaximum { .. }`, or `UnsponsorableActionRefused { action_kind }`.
//! - `BRANCH-SETTINGS-PAYLOAD-OR-RESPONSE-BOUND-REFUSAL`: Condition: `params.max_call_payload_bytes` lies outside `MIN_INTENT_CALL_PAYLOAD_BYTES..=MAX_INTENT_CALL_PAYLOAD_BYTES`, or `params.max_wire_response_bytes` lies outside `MIN_WIRE_RESPONSE_BYTES..=MAX_WIRE_RESPONSE_BYTES`.
//!   Decision: refuses unbounded intent calldata or remote HTTP/JSON-RPC response buffer ceilings (`XA-01`, `LC-13`).
//!   Dependency: none.
//!   Outcome: returns `Err(PaymasterSettingsConfigurationRefusal::CallPayloadBoundOutOfBounds { .. })` or `Err(PaymasterSettingsConfigurationRefusal::WireResponseBoundOutOfBounds { .. })`.
//! - `BRANCH-SETTINGS-VALID`: Condition: `tls_profile`, `admitted_chain_ids`, `accepted_quota_allowance_forms`, `accepted_actions`, `max_call_payload_bytes`, and `max_wire_response_bytes` all pass validation.
//!   Decision: projects `accepted_chain_namespaces`, `accepted_signed_intent_forms` (`Eip155` -> `EvmEip712`, `ChainPq` -> `PqNativeMlDsa87`), and `accepted_sponsorship_envelope_forms` (`Eip155` -> `BaseErc4337Paymaster`, `ChainPq` -> `ChainPqNativeMlDsa87`) deterministically into `BTreeSet`s and constructs `PaymasterSubmissionSettings`.
//!   Dependency: `TlsProfileDescriptor::decode_receipt`, `Caip2ChainId::namespace`, and `is_action_sponsorable_on_free_path`.
//!   Outcome: returns `Ok(PaymasterSubmissionSettings)`.
//!
//! Branches (`admit_paymaster_settings_from_bytes`):
//! - `BRANCH-ADMIT-BYTES-EMPTY-OR-OVER-LIMIT`: Condition: `raw_json.is_empty()` or `raw_json.len() > MAX_SETTINGS_DOCUMENT_BYTES` (`16_384`).
//!   Decision: enforces pre-parse byte ceiling before invoking JSON deserialization (`XA-01`).
//!   Dependency: none.
//!   Outcome: returns `Err(PaymasterSettingsConfigurationRefusal::EmptyDocument)` or `Err(PaymasterSettingsConfigurationRefusal::DocumentExceedsMaxBytes { actual_bytes: raw_json.len(), max_bytes: MAX_SETTINGS_DOCUMENT_BYTES })`.
//! - `BRANCH-ADMIT-BYTES-INVALID-JSON`: Condition: `raw_json.len()` is in `1..=MAX_SETTINGS_DOCUMENT_BYTES` and `serde_json::from_slice::<serde_json::Value>(raw_json)` fails.
//!   Decision: fails closed on malformed UTF-8 or JSON syntax without exposing raw input bytes.
//!   Dependency: `serde_json::from_slice`.
//!   Outcome: returns `Err(PaymasterSettingsConfigurationRefusal::InvalidJsonSyntax { byte_length: raw_json.len() })`.
//! - `BRANCH-ADMIT-BYTES-DELEGATE`: Condition: `serde_json::from_slice::<serde_json::Value>(raw_json)` succeeds.
//!   Decision: hands the parsed `serde_json::Value` directly to `admit_paymaster_settings_from_value`.
//!   Dependency: `serde_json::from_slice` and `admit_paymaster_settings_from_value`.
//!   Outcome: returns the exact `PaymasterSettingsAdmissionReturn` produced by `admit_paymaster_settings_from_value`.
//!
//! Branches (`admit_paymaster_settings_from_value`):
//! - `BRANCH-ADMIT-VALUE-NON-OBJECT-OR-UNKNOWN-KEY`: Condition: `document` is not a JSON object (`Value::Object`), or any top-level key fails `PaymasterSettingKey::try_from_name`.
//!   Decision: refuses non-object roots and unknown/extra configuration keys ahead of field narrowing (`XA-01`).
//!   Dependency: `PaymasterSettingKey::try_from_name`.
//!   Outcome: returns `Err(PaymasterSettingsConfigurationRefusal::RootNotJsonObject)` or `Err(PaymasterSettingsConfigurationRefusal::UnknownSettingKey { unrecognized_key })`.
//! - `BRANCH-ADMIT-VALUE-SCHEMA-VERSION-REFUSAL`: Condition: `"schema_version"` is missing, non-string, or unrecognized by `PaymasterSettingsSchemaVersion::try_from_name`.
//!   Decision: enforces explicit additive schema-version admission (`XA-01`).
//!   Dependency: `PaymasterSettingsSchemaVersion::try_from_name`.
//!   Outcome: returns `Err(PaymasterSettingsConfigurationRefusal::MissingRequiredField { field: PaymasterSettingKey::SchemaVersion })`, `InvalidFieldType { field: PaymasterSettingKey::SchemaVersion }`, or `UnsupportedSchemaVersion { unrecognized_version }`.
//! - `BRANCH-ADMIT-VALUE-POLICY-GUARD-REFUSAL`: Condition: optional `"zero_rtt_early_data_enabled"` is `true` (or non-bool), optional `"allow_nonzero_paid"` is `true` (or non-bool), or optional `"replay_keying_mode"` is non-string, unknown, or not `ReplayKeyingModeIdentifier::IntentCounter`.
//!   Decision: enforces `XA-11` `0-RTT` rejection, `RO-02` free-path-only sponsorship, and `X33` explicit `IntentCounter` replay keying at configuration intake.
//!   Dependency: `ReplayKeyingModeIdentifier::try_from_name` from [`protocol_products::key_commitment`].
//!   Outcome: returns `Err(PaymasterSettingsConfigurationRefusal::ZeroRttForbidden)`, `NonzeroPaidSponsorshipForbidden`, `InvalidReplayKeyingMode { actual_mode }`, `InvalidFieldType { field }`, or `KeyCommitment(error)`.
//! - `BRANCH-ADMIT-VALUE-FIELD-TYPE-OR-REQUIRED-REFUSAL`: Condition: required `"endpoint_url"` or `"admitted_chain_ids"` is absent, or any present field has the wrong JSON type (non-string, non-array, non-integer, negative integer, or out-of-range integer for `usize`/`u64`/`u32`/`u8`).
//!   Decision: narrows untrusted `serde_json::Value` fields strictly with checked integer conversions (`u8::try_from`, `u32::try_from`, `usize::try_from`).
//!   Dependency: `u8::try_from`, `u32::try_from`, and `usize::try_from`.
//!   Outcome: returns `Err(PaymasterSettingsConfigurationRefusal::MissingRequiredField { field })` or `Err(PaymasterSettingsConfigurationRefusal::InvalidFieldType { field })`.
//! - `BRANCH-ADMIT-VALUE-TLS-OR-IDENTIFIER-REFUSAL`: Condition: `"endpoint_url"` fails `PaymasterEndpointUrl::try_new`, `"admitted_chain_ids"` entry fails `Caip2ChainId::try_from_caip2_text`, `"accepted_quota_allowance_forms"` entry fails `QuotaAllowanceFormDescriptor::try_from_name`, `"accepted_actions"` entry fails `IntentActionKind::try_from_name`, `"tls_fallback_floor_group"` fails `TlsKeyExchangeGroupIdentifier::try_from_name`, `"pinned_mldsa87_key_commitment_hex"` fails `128`-char hex decoding, or `TlsProfileDescriptor::try_new` refuses the assembled profile.
//!   Decision: delegates domain identifier, `CAIP-2`, endpoint, and `XA-11` TLS profile validation to their owning constructors.
//!   Dependency: `PaymasterEndpointUrl::try_new`, `Caip2ChainId::try_from_caip2_text`, `QuotaAllowanceFormDescriptor::try_from_name`, `IntentActionKind::try_from_name`, `TlsKeyExchangeGroupIdentifier::try_from_name`, and `TlsProfileDescriptor::try_new`.
//!   Outcome: returns the typed `Err(PaymasterSettingsConfigurationRefusal)` preserving callee errors unchanged.
//! - `BRANCH-ADMIT-VALUE-BOUNDS-OR-SETTINGS-REFUSAL`: Condition: `PaymasterLiabilityBounds::try_new`, `PaymasterRetryBackoffPolicy::try_new`, or `PaymasterSubmissionSettings::try_new` refuses the narrowed and defaulted parameters.
//!   Decision: delegates `LC-10` liability bounds, deadline/backoff bounds, and cross-field settings invariants to their typed constructors.
//!   Dependency: `PaymasterLiabilityBounds::try_new`, `PaymasterRetryBackoffPolicy::try_new`, and `PaymasterSubmissionSettings::try_new`.
//!   Outcome: returns the exact `Err(PaymasterSettingsConfigurationRefusal)`.
//! - `BRANCH-ADMIT-VALUE-VALID`: Condition: JSON object passes closed-key admission, `V1` schema version, policy guards, required fields, optional defaults, `XA-11` `TlsProfileDescriptor` construction, `LC-10` liability bounds, deadline/backoff bounds, and `PaymasterSubmissionSettings::try_new`.
//!   Decision: applies declared defaults for any omitted optional keys and returns the admitted `PaymasterSubmissionSettings`.
//!   Dependency: `PaymasterEndpointUrl::try_new`, `TlsProfileDescriptor::try_new`, `PaymasterLiabilityBounds::try_new`, `PaymasterRetryBackoffPolicy::try_new`, and `PaymasterSubmissionSettings::try_new`.
//!   Outcome: returns `Ok(PaymasterSubmissionSettings)`.

mod admit;
mod error_fmt;
mod identifiers;
mod interface;
mod interface_error;
#[cfg(any(test, feature = "test-support"))]
mod mock;
#[cfg(any(test, feature = "test-support"))]
mod mock_proptest;
mod settings_value;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_admit;
#[cfg(test)]
mod test_proptest;
#[cfg(test)]
mod test_settings_value;
#[cfg(test)]
mod test_values;
mod values;

pub use self::interface::{
    AdmitPaymasterSettingsFromBytesFn, AdmitPaymasterSettingsFromValueFn,
    DEFAULT_CALL_DEADLINE_MILLIS, DEFAULT_HTTPS_PORT, DEFAULT_INITIAL_BACKOFF_MILLIS,
    DEFAULT_LIABILITY_WINDOW_SECONDS, DEFAULT_MAX_BACKOFF_MILLIS, DEFAULT_MAX_CALL_PAYLOAD_BYTES,
    DEFAULT_MAX_GLOBAL_SPONSOR_UNITS_PER_WINDOW, DEFAULT_MAX_RETRY_ATTEMPTS,
    DEFAULT_MAX_SPONSOR_UNITS_PER_IDENTITY_WINDOW, DEFAULT_MAX_SPONSOR_UNITS_PER_INTENT,
    DEFAULT_MAX_SPONSORED_INTENTS_PER_IDENTITY_WINDOW, DEFAULT_MAX_WIRE_RESPONSE_BYTES,
    MAX_ADMITTED_CHAIN_IDS, MAX_BACKOFF_MILLIS, MAX_ENDPOINT_HOST_BYTES, MAX_ENDPOINT_URL_BYTES,
    MAX_INITIAL_BACKOFF_MILLIS, MAX_RETRY_ATTEMPTS, MAX_SETTINGS_DOCUMENT_BYTES,
    MAX_SPONSORED_INTENTS_PER_IDENTITY_WINDOW, MAX_WIRE_RESPONSE_BYTES, MIN_ENDPOINT_URL_BYTES,
    MIN_INITIAL_BACKOFF_MILLIS, MIN_WIRE_RESPONSE_BYTES, PINNED_KEY_COMMITMENT_HEX_BYTES,
    PaymasterEndpointUrl, PaymasterEndpointUrlAdmissionReturn,
    PaymasterEndpointUrlConstructorParams, PaymasterLiabilityBounds,
    PaymasterLiabilityBoundsAdmissionReturn, PaymasterLiabilityBoundsConstructorParams,
    PaymasterRetryBackoffPolicy, PaymasterRetryBackoffPolicyAdmissionReturn,
    PaymasterRetryBackoffPolicyConstructorParams, PaymasterSettingKey,
    PaymasterSettingKeyAdmissionReturn, PaymasterSettingsAdmissionReturn,
    PaymasterSettingsConfigurationRefusal, PaymasterSettingsDomain,
    PaymasterSettingsDomainAdmissionReturn, PaymasterSettingsSchemaVersion,
    PaymasterSettingsSchemaVersionAdmissionReturn, PaymasterSubmissionSettings,
    PaymasterSubmissionSettingsConstructorParams,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::interface::{
    PaymasterSettingsBytesStrategy, PaymasterSettingsFuzzRegressionCase,
    PaymasterSubmissionSettingsStrategy,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock::{
    PaymasterEndpointUrlConstructorParamsOverrides, PaymasterEndpointUrlOverrides,
    PaymasterLiabilityBoundsConstructorParamsOverrides, PaymasterLiabilityBoundsOverrides,
    PaymasterRetryBackoffPolicyConstructorParamsOverrides, PaymasterRetryBackoffPolicyOverrides,
    PaymasterSettingsFuzzRegressionCaseOverrides,
    PaymasterSubmissionSettingsConstructorParamsOverrides, PaymasterSubmissionSettingsOverrides,
    build_paymaster_endpoint_url, build_paymaster_endpoint_url_constructor_params,
    build_paymaster_liability_bounds, build_paymaster_liability_bounds_constructor_params,
    build_paymaster_retry_backoff_policy, build_paymaster_retry_backoff_policy_constructor_params,
    build_paymaster_settings_fuzz_regression_case, build_paymaster_submission_settings,
    build_paymaster_submission_settings_constructor_params,
    mock_admit_paymaster_settings_from_bytes, mock_admit_paymaster_settings_from_value,
    paymaster_settings_fuzz_regression_cases,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock_proptest::{
    arb_malformed_paymaster_settings_bytes, arb_paymaster_submission_settings,
    arb_paymaster_submission_settings_json,
};

/// Enforces the `1..=MAX_SETTINGS_DOCUMENT_BYTES` pre-parse byte ceiling, parses untrusted UTF-8 JSON bytes into `serde_json::Value`, and delegates to [`admit_paymaster_settings_from_value`] (`XA-01`, `XA-11`, `RO-01`, `RO-02`, `X33`, `LC-10`, `LC-13`, `LC07`).
///
/// # Examples
///
/// ```
/// // Covers: XA-01, XA-11, RO-01, RO-02, X33, LC-10, LC-13, LC07, BRANCH-ADMIT-BYTES-DELEGATE, BRANCH-ADMIT-VALUE-VALID
/// // Contract: admit_paymaster_settings_from_bytes admits bounded JSON bytes for a minimal Eip155 configuration and applies declared defaults.
/// // Arrange: compact UTF-8 JSON bytes specifying schema_version "v1", an https:// endpoint_url, and eip155:8453.
/// // Act: call admit_paymaster_settings_from_bytes over the byte slice.
/// // Assert: returns Ok(PaymasterSubmissionSettings) with Paymaster identifier, Sponsored funding mode, ZeroPricedFreePath payment class, and IntentCounter replay keying.
/// use adapter_submission_paymaster::settings::{
///     PaymasterSettingsConfigurationRefusal, admit_paymaster_settings_from_bytes,
/// };
/// use protocol_products::key_commitment::ReplayKeyingModeIdentifier;
/// use submission_port::declaration::{
///     SubmissionFundingMode, SubmissionIdentifier, SubmissionPaymentClassForm,
/// };
///
/// // Arrange
/// let raw = br#"{"schema_version":"v1","endpoint_url":"https://paymaster.example.invalid/rpc","admitted_chain_ids":["eip155:8453"]}"#;
///
/// // Act
/// let settings = admit_paymaster_settings_from_bytes(raw)?;
///
/// // Assert
/// assert_eq!(settings.identifier(), SubmissionIdentifier::Paymaster);
/// assert_eq!(settings.funding_mode(), SubmissionFundingMode::Sponsored);
/// assert_eq!(settings.payment_class(), SubmissionPaymentClassForm::ZeroPricedFreePath);
/// assert_eq!(settings.replay_keying_mode(), ReplayKeyingModeIdentifier::IntentCounter);
/// # Ok::<(), PaymasterSettingsConfigurationRefusal>(())
/// ```
pub fn admit_paymaster_settings_from_bytes(raw_json: &[u8]) -> PaymasterSettingsAdmissionReturn {
    self::admit::admit_from_bytes(raw_json)
}

/// Narrows an untrusted `serde_json::Value` configuration object into a validated [`PaymasterSubmissionSettings`] (`XA-01`, `XA-11`, `RO-01`, `RO-02`, `X33`, `LC-10`, `LC-13`, `LC07`).
///
/// # Examples
///
/// ```
/// // Covers: XA-01, XA-11, RO-02, X33, BRANCH-ADMIT-VALUE-POLICY-GUARD-REFUSAL
/// // Contract: admit_paymaster_settings_from_value refuses a document attempting to enable TLS 1.3 0-RTT early data with ZeroRttForbidden.
/// // Arrange: JSON object setting zero_rtt_early_data_enabled to true.
/// // Act: call admit_paymaster_settings_from_value.
/// // Assert: returns Err(PaymasterSettingsConfigurationRefusal::ZeroRttForbidden).
/// use adapter_submission_paymaster::settings::{
///     PaymasterSettingsConfigurationRefusal, admit_paymaster_settings_from_value,
/// };
/// use serde_json::json;
///
/// // Arrange
/// let doc = json!({
///     "schema_version": "v1",
///     "endpoint_url": "https://paymaster.example.invalid/rpc",
///     "admitted_chain_ids": ["eip155:8453"],
///     "zero_rtt_early_data_enabled": true
/// });
///
/// // Act
/// let outcome = admit_paymaster_settings_from_value(&doc);
///
/// // Assert
/// assert_eq!(outcome, Err(PaymasterSettingsConfigurationRefusal::ZeroRttForbidden));
/// ```
pub fn admit_paymaster_settings_from_value(
    document: &serde_json::Value,
) -> PaymasterSettingsAdmissionReturn {
    self::admit::admit_from_value(document)
}
