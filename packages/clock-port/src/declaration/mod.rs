//! Closed member identification, holder-scoped least-authority scope, wall-clock and monotonic timestamp form descriptors, additive-versioned clock boundary products, and member declarations over [`boundary_wrappers::idempotency_primitives`].
//!
//! This family leaf folder depends exclusively on [`boundary_wrappers::idempotency_primitives`] with zero process-boundary, concrete, or vendor dependencies, zero telemetry reporting, and zero `tracing` or `telemetry-capture` dependencies (adapters alone report telemetry), owning the `clock-port` member identifier, holder-scoped authority descriptors, bounded `τ_soft`/`τ_wallet` freshness and `XA-10` retry-backoff form descriptors, additive-versioned request and timestamp boundary products, and static member declarations:
//! - Named slot, framing, and domain constants (each carrying its declarative rationale):
//!   - Slot names `CLOCK_REQUEST_INPUT_SLOT` (`"clock_request"`) and `CLOCK_TIMESTAMP_OUTPUT_SLOT` (`"clock_timestamp"`).
//!   - Canonical framing prefixes `CLOCK_REQUEST_DOMAIN_MAGIC` (`*b"CR"`) and `CLOCK_TIMESTAMP_DOMAIN_MAGIC` (`*b"CT"`), `CLOCK_PRODUCT_HEADER_BYTE_LENGTH` (`4`: `2`-byte ASCII domain magic, `1`-byte `ClockEncodingVersion` tag, and `1`-byte `ClockOperationKind` tag), and pre-parse size ceiling `MAX_CLOCK_PRODUCT_ENCODING_BYTE_LENGTH` (`256`). Rationale: distinct `2`-byte domain prefixes prevent cross-slot substitution between encoded requests and timestamp receipts, and the `256`-byte pre-parse ceiling bounds receipt buffer inspection ahead of header parsing while reserving fixed headroom above the `55`-byte maximum `V1` frame for additive future encoding versions without unbounded allocation.
//!   - Wall-clock and monotonic representation bounds `MIN_WALL_CLOCK_UNIX_MILLIS` (`MIN_ISSUED_AT_UNIX_MILLIS = 1_u64` from [`boundary_wrappers::idempotency_primitives`]) and `MAX_REPRESENTABLE_CLOCK_MILLIS` (`9_223_372_036_854_775_807_u64`, matching `i64::MAX` via `u64::try_from(i64::MAX)`). Rationale: anchoring `MIN_WALL_CLOCK_UNIX_MILLIS` to `MIN_ISSUED_AT_UNIX_MILLIS` guarantees every emitted wall-clock timestamp is directly admissible by `StageIdempotencyKey`, `ObservedServiceSettlement`, and `SettlementOutcomeEnvelope`, while `MAX_REPRESENTABLE_CLOCK_MILLIS` confines timestamps and durations to non-negative signed-64-bit milliseconds so values never wrap signed OS `timespec` structs or ordered B-tree keys.
//!   - Freshness window floor `MIN_FRESHNESS_WINDOW_MILLIS` (`1_u64`). Rationale: requires positive `τ_soft` and `τ_wallet` windows while imposing no upper ceiling below `MAX_REPRESENTABLE_CLOCK_MILLIS`, because deployment hash-card freshness parameters carry no protocol-imposed window cap and admit only stricter-only local client policy caps.
//!   - Retry-backoff and declaration bounds `MIN_RETRY_DELAY_MILLIS` (`1_u64`), `MAX_RETRY_CEILING_MILLIS` (`3_600_000_u64`), `MAX_RETRY_ATTEMPTS` (`63_u32`, admitting `0`-based `attempt_index <= MAX_RETRY_ATTEMPT_INDEX` where `MAX_RETRY_ATTEMPT_INDEX = 62_u32`), and `MAX_DECLARED_CLOCK_FORMS` (`16_usize`). Rationale: `1..=3_600_000` ms retry bounds forbid zero-delay busy-spin loops and cap any single `XA-10` backoff wait to one hour so retries stay responsive to drain and cancellation deadlines; `63` attempts keep shift exponents within 63-bit millisecond arithmetic prior to ceiling clamping; and `16` declared forms bound pre-run fold scans.
//! - Closed-set identifier types (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`), all omitting `std::fmt::Display` so boundary rendering routes exclusively through exhaustive `name(self) -> &'static str` while `Debug` (and `ClockDeclarationError`'s `Display`) remain strictly diagnostics-only and are never admitted, compared, keyed, or persisted at boundaries:
//!   - Member identifier `ClockIdentifier` enumerating `OsClock` (sole production OS clock adapter member implemented by `adapter-clock-os`, carrying zero test-double variants in production selection), with canonical spelling `ClockIdentifier::name` (`"os_clock"`) and boundary configuration admission `ClockIdentifier::from_name(spelling: &str) -> ClockIdentifierReturn` (`Result<ClockIdentifier, ClockDeclarationError>`).
//!   - Cohesive operation identifier `ClockOperationKind` enumerating `WallClockSample`, `MonotonicSample`, `FreshnessWindowCheck`, and `RetryBackoffWait`, with `ClockOperationKind::name` (`"wall_clock_sample"`, `"monotonic_sample"`, `"freshness_window_check"`, `"retry_backoff_wait"`), nonzero framing tag `ClockOperationKind::tag` (`1_u8..=4_u8`), wire tag admission `ClockOperationKind::from_tag(tag: u8) -> ClockOperationKindReturn`, and read/wait partition `ClockOperationKind::is_read(self) -> bool` (`true` for direct synchronous no-deadline time reads `WallClockSample`, `MonotonicSample`, and `FreshnessWindowCheck`; `false` for deadlined future-returning `RetryBackoffWait`). Rationale: nonzero `1_u8..=4_u8` tags ensure zeroed buffers fail closed at the framing byte, and `is_read` single-sources the split between direct time reads and deadlined retry waits across `IClockPort`, `clock-port/call`, and `clock-port/port_substitute`.
//!   - Holder-scoped least-authority handle descriptor `ClockAuthorityScope` enumerating `WallClockReadOnly` (`"wall_clock_read_only"`), `MonotonicReadOnly` (`"monotonic_read_only"`), `WallAndMonotonicReadOnly` (`"wall_and_monotonic_read_only"`), `MonotonicReadAndWait` (`"monotonic_read_and_wait"`), and `WallAndMonotonicReadAndWait` (`"wall_and_monotonic_read_and_wait"`), with `ClockAuthorityScope::name`, boundary settings admission `ClockAuthorityScope::from_name(spelling: &str) -> ClockAuthorityScopeReturn`, `ClockAuthorityScope::permits_operation(self, operation: ClockOperationKind) -> bool`, and partial-order containment `ClockAuthorityScope::permits_scope(self, requested: ClockAuthorityScope) -> bool`.
//!     Rationale: separates calendar wall-clock observation authority, monotonic elapsed-tick authority, and retry-sleep authority so each composition-root adapter handle grants only the clock domains and wait capability its holder's declaration names, and no holder can widen its handle's scope.
//!   - Additive canonical encoding-version identifier `ClockEncodingVersion` enumerating `V1`, with `ClockEncodingVersion::name` (`"v1"`), nonzero framing tag `ClockEncodingVersion::tag` (`1_u8`), and receipt-version admission `ClockEncodingVersion::from_tag(tag: u8) -> ClockEncodingVersionReturn` refusing unrecognized or unretained version bytes (`0_u8` or `> 1_u8`) with `ClockDeclarationError::UnsupportedEncodingVersion { version_tag: tag }`. Rationale: additive version framing preserves existing `V1` encodings unchanged as future variants are added and surfaces unreadable versions as receipt-decoder value refusals.
//!   - Freshness classification identifier `ClockFreshnessVerdict` enumerating `FreshWithinWindow`, `StalePastWindow`, and `ClockRegressionDetected`, with `ClockFreshnessVerdict::name` (`"fresh_within_window"`, `"stale_past_window"`, `"clock_regression_detected"`), nonzero framing tag `ClockFreshnessVerdict::tag` (`1_u8..=3_u8`), and wire tag admission `ClockFreshnessVerdict::from_tag(tag: u8) -> ClockFreshnessVerdictReturn`. Rationale: separates over-age `τ_soft`/`τ_wallet` staleness from backward wall-clock steps so both fail closed with distinct diagnostics under `XA-06`.
//! - Validated form-bound descriptors, closed form descriptors, stage plan parameters, and member declarations:
//!   - Freshness bound descriptor `FreshnessWindowBounds` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`) holding private `declared_window_millis: u64` (`MIN_FRESHNESS_WINDOW_MILLIS..=MAX_REPRESENTABLE_CLOCK_MILLIS`) and private `stricter_local_cap_millis: Option<u64>` (`Some(cap)` bounded to `MIN_FRESHNESS_WINDOW_MILLIS..=declared_window_millis` so conforming-client policy never loosens a deployment's declared `τ_soft` or `τ_wallet`), constructed exclusively via `FreshnessWindowBounds::try_new(params: FreshnessWindowBoundsParams) -> FreshnessWindowBoundsReturn`.
//!   - `FreshnessWindowBounds` exposes `declared_window_millis`, `stricter_local_cap_millis`, `effective_window_millis`, checked-subtraction freshness classification `evaluate_freshness(self, params: EvaluateFreshnessParams) -> FreshnessEvaluationReturn` returning `FreshnessEvaluation { verdict: ClockFreshnessVerdict, delta_millis: u64 }`, and checked-addition lease/view deadline calculation `compute_expiry_deadline(self, anchor_millis: u64) -> ClockMillisReturn` (`Result<u64, ClockDeclarationError>`).
//!   - Retry-backoff bound descriptor `RetryBackoffBounds` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`) holding private `base_delay_millis: u64` (`MIN_RETRY_DELAY_MILLIS..=max_ceiling_millis`), private `max_ceiling_millis: u64` (`MIN_RETRY_DELAY_MILLIS..=MAX_RETRY_CEILING_MILLIS`), and private `max_attempts: u32` (`1..=MAX_RETRY_ATTEMPTS`), constructed exclusively via `RetryBackoffBounds::try_new(params: RetryBackoffBoundsParams) -> RetryBackoffBoundsReturn`.
//!   - `RetryBackoffBounds` exposes `base_delay_millis`, `max_ceiling_millis`, `max_attempts`, and checked-arithmetic `XA-10` exponential-backoff calculation `compute_backoff_delay(self, params: RetryBackoffDelayParams) -> ClockMillisReturn` using `1_u64.checked_shl`, `u64::checked_mul` (clamping exponential scaling to `max_ceiling_millis`), and `u64::checked_add` for bounded jitter (refusing `u64` overflow and clamping total wait to `max_ceiling_millis`).
//!   - Closed input form descriptor `ClockRequestForm` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`) enumerating `WallClockSample`, `MonotonicSample`, `FreshnessWindowCheck(FreshnessWindowBounds)`, and `RetryBackoffWait(RetryBackoffBounds)`, exposing `operation_kind(self) -> ClockOperationKind`, read/wait classification `is_read(self) -> bool` (delegating to `self.operation_kind().is_read()`), and deterministic output-form inheritance `expected_output_form(self) -> ClockTimestampForm` from input slot `CLOCK_REQUEST_INPUT_SLOT` to output slot `CLOCK_TIMESTAMP_OUTPUT_SLOT`.
//!   - Closed output form descriptor `ClockTimestampForm` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`) enumerating `WallClock`, `Monotonic`, `FreshnessEvaluated(FreshnessWindowBounds)`, and `RetryWindowCompleted(RetryBackoffBounds)`, exposing `operation_kind(self) -> ClockOperationKind` and inheriting `FreshnessWindowBounds` or `RetryBackoffBounds` directly from the paired `ClockRequestForm`.
//!   - Stage plan parameters `ClockStagePlanParams` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`) holding `pub required_authority_scope: ClockAuthorityScope` and `pub requested_form: ClockRequestForm` so every stage's input and output forms are computable from declarations and plan parameters alone before execution.
//!   - Static member declaration `ClockDeclaration` (`Clone`, `Debug`, `PartialEq`, `Eq`) holding private `identifier: ClockIdentifier`, holder-scoped `granted_authority_scope: ClockAuthorityScope`, non-empty canonically ordered `accepted_request_forms: BTreeSet<ClockRequestForm>` (`1..=MAX_DECLARED_CLOCK_FORMS`, every form permitted by `granted_authority_scope`, with uniqueness and ascending `Ord` guaranteed by `BTreeSet`), and `can_raise_post_admission_refusal_or_failure: bool` (`true`), constructed exclusively via `ClockDeclaration::try_new(params: ClockDeclarationConstructorParams) -> ClockDeclarationReturn` and exposing `identifier`, `granted_authority_scope`, `accepted_request_forms` (`&BTreeSet<ClockRequestForm>`), `accepts_request_form`, `performs_irreversible_effect` (`false`, non-irreversible with safe crash-repetition and zero store custody), `has_inner_family_selections` (`false`), and `can_raise_post_admission_refusal_or_failure` (`true`).
//! - Additive-versioned canonical boundary product wrappers, typed views, encoders, and receipt-decoder conformance checks:
//!   - Request typed view `ClockRequestView` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`) enumerating `WallClockSample` (`4`-byte `V1` frame), `MonotonicSample` (`4`-byte `V1` frame), `FreshnessWindowCheck { anchor_millis: u64, require_nonzero_unix_anchor: bool }` (`30`-byte `V1` frame), and `RetryBackoffWait { attempt_index: u32, jitter_millis: u64, computed_wait_millis: u64 }` (`44`-byte `V1` frame), wrapped in `ClockRequestProduct` (`Clone`, `Debug`, `PartialEq`, `Eq`) holding private `form: ClockRequestForm` and private `encoding: Vec<u8>`, built solely through `ClockRequestProduct::encode(params: EncodeClockRequestParams) -> ClockRequestProductReturn`, and read solely through `ClockRequestProduct::decode_receipt(&self, accepted_form: ClockRequestForm) -> ClockRequestViewReturn` (plus `form` and `encoded_byte_length`).
//!   - Timestamp typed view `ClockTimestampView` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`) enumerating `WallClock { unix_millis: u64 }` (`12`-byte `V1` frame), `Monotonic { monotonic_millis: u64 }` (`12`-byte `V1` frame), `FreshnessEvaluated { anchor_millis: u64, evaluated_unix_millis: u64, evaluated_monotonic_millis: u64, require_nonzero_unix_anchor: bool, evaluation: FreshnessEvaluation }` (`55`-byte `V1` frame), and `RetryWindowCompleted { started_monotonic_millis: u64, completed_monotonic_millis: u64, waited_millis: u64 }` (`48`-byte `V1` frame).
//!   - Timestamp boundary product wrapper `ClockTimestampProduct` (`Clone`, `Debug`, `PartialEq`, `Eq`) wrapping `ClockTimestampView`, holding private `form: ClockTimestampForm` and private `encoding: Vec<u8>`, built solely through `ClockTimestampProduct::encode(params: EncodeClockTimestampParams) -> ClockTimestampProductReturn`, and read solely through `ClockTimestampProduct::decode_receipt(&self, accepted_form: ClockTimestampForm) -> ClockTimestampViewReturn` (plus `form` and `encoded_byte_length`).
//! - Secret-free, heap-free, thread-safe typed validation and receipt-decode error `ClockDeclarationError` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`, zero `Arc` or `Rc`):
//!   - Boundary admission and tag variants: `UnknownClockIdentifierName`, `UnknownClockAuthorityScopeName`, `UnknownClockOperationKindTag { tag: u8 }`, `UnsupportedEncodingVersion { version_tag: u8 }`, and `UnknownClockFreshnessVerdictTag { tag: u8 }`.
//!   - Freshness, retry-backoff, and arithmetic variants: `ZeroFreshnessWindow`, `FreshnessWindowExceedsMaximum { actual_millis: u64, max_millis: u64 }`, `ZeroLocalPolicyCap`, `LocalPolicyCapExceedsDeclaredWindow { local_cap_millis: u64, declared_window_millis: u64 }`, `ZeroWallClockTimestamp`, `TimestampExceedsMaximum { actual_millis: u64, max_millis: u64 }`, `TimestampArithmeticOverflow`, `ZeroRetryDelay`, `RetryCeilingExceedsMaximum { actual_millis: u64, max_millis: u64 }`, `RetryBaseDelayExceedsCeiling { base_delay_millis: u64, max_ceiling_millis: u64 }`, `InvalidRetryMaxAttempts { actual_attempts: u32, max_attempts: u32 }`, `RetryAttemptExceedsMaxAttempts { attempt_index: u32, max_attempts: u32 }`, and `RetryJitterExceedsCeiling { jitter_millis: u64, max_ceiling_millis: u64 }`.
//!   - Declaration and pre-encode validation variants: `EmptyAcceptedRequestForms`, `AcceptedRequestFormsExceedMaximum { actual_count: usize, max_count: usize }`, `AcceptedFormExceedsAuthorityScope { granted_scope: ClockAuthorityScope, offending_operation: ClockOperationKind }`, `PostAdmissionFailureFlagRequired`, `FormViewOperationMismatch { form_operation: ClockOperationKind, view_operation: ClockOperationKind }`, `ComputedBackoffMismatch { expected_wait_millis: u64, actual_wait_millis: u64 }`, `RetryWaitOutOfBounds { actual_wait_millis: u64, max_ceiling_millis: u64 }`, `MonotonicCompletionRegression { min_expected_millis: u64, actual_completed_millis: u64 }`, and `FreshnessEvaluationMismatch { expected: FreshnessEvaluation, actual: FreshnessEvaluation }`.
//!   - Product receipt-decode value-refusal variants: `EncodingExceedsMaxByteLength { actual_byte_length: usize, max_byte_length: usize }`, `TruncatedProductHeader { actual_byte_length: usize }`, `RequestFormDescriptorMismatch { expected: ClockRequestForm, actual: ClockRequestForm }`, `TimestampFormDescriptorMismatch { expected: ClockTimestampForm, actual: ClockTimestampForm }`, `InvalidDomainMagic { actual_magic: [u8; 2] }`, `InvalidFrameByteLength { expected_byte_length: usize, actual_byte_length: usize }`, `InvalidBooleanFlagByte { byte: u8 }`, `NonCanonicalDisabledCapField { non_zero_value: u64 }`, and `EncodedFormBoundsMismatch`.
//! - `#[cfg(any(test, feature = "test-support"))]` builders, multi-sample product form generators, malformed-encoding generators, and coverage-guided fuzz target:
//!   - `Option`-override builders for every owned struct and constructor/encoder parameter struct (`FreshnessWindowBoundsParams`, `FreshnessWindowBounds`, `EvaluateFreshnessParams`, `FreshnessEvaluation`, `RetryBackoffBoundsParams`, `RetryBackoffBounds`, `RetryBackoffDelayParams`, `ClockStagePlanParams`, `ClockDeclarationConstructorParams`, `ClockDeclaration`, `EncodeClockRequestParams`, `ClockRequestProduct`, `EncodeClockTimestampParams`, and `ClockTimestampProduct`).
//!   - Deterministic `proptest`-seeded multi-sample form builders (`generate_valid_clock_request_products`, `generate_valid_clock_timestamp_products`) covering every `ClockRequestForm` and `ClockTimestampForm` variant across declared boundary extremes and interior ranges, replaying persisted minimal-failing-case regression fixtures before seeded generation.
//!   - Malformed-encoding generators (`generate_malformed_clock_request_products`, `generate_malformed_clock_timestamp_products`) and `test-support`-only raw-frame wrappers (`wrap_raw_clock_request_encoding_for_test`, `wrap_raw_clock_timestamp_encoding_for_test`) emitting oversized frames, truncated headers, wrong domain magic, unsupported encoding version tags (`0_u8`, `2_u8..=u8::MAX`), mismatched operation tags and embedded bounds, non-canonical disabled-cap bytes, invalid boolean bytes, out-of-range timestamps, forged freshness evaluations, mismatched backoff delays, and overflowing/regressed monotonic wait completions under valid form descriptors.
//!   - Coverage-guided fuzz target `fuzz/fuzz_targets/declaration.rs` in the package's fuzz crate (`fuzz/Cargo.toml`) exercising only the public and `test-support` surface (`ClockRequestProduct::decode_receipt`, `ClockTimestampProduct::decode_receipt`, `ClockIdentifier::from_name`, `ClockAuthorityScope::from_name`, `ClockOperationKind::from_tag`, `ClockEncodingVersion::from_tag`, and `ClockFreshnessVerdict::from_tag`), seeded from `generate_malformed_clock_request_products` and `generate_malformed_clock_timestamp_products`, with reduced failing inputs persisted as unit-test regression fixtures.
//!
//! Requirements:
//! - `XA-06@v3`
//! - `XA-10@v3`
//!
//! Branches (`ClockIdentifier::name`):
//! - `BRANCH-CLOCK-ID-SPELLING`: Condition: `self` is any closed `ClockIdentifier` variant (`OsClock`). Decision: exhaustive `match` maps `OsClock` to `"os_clock"`. Dependency: none. Outcome: returns `"os_clock"`.
//!
//! Branches (`ClockIdentifier::from_name`):
//! - `BRANCH-CLOCK-ID-FROM-NAME-VALID`: Condition: `spelling == "os_clock"`. Decision: matches the canonical boundary spelling of `ClockIdentifier::OsClock`. Dependency: none. Outcome: returns `Ok(ClockIdentifier::OsClock)`.
//! - `BRANCH-CLOCK-ID-FROM-NAME-UNKNOWN`: Condition: `spelling != "os_clock"`. Decision: refuses unrecognized member spelling fail-closed at the configuration boundary. Dependency: none. Outcome: returns `Err(ClockDeclarationError::UnknownClockIdentifierName)`.
//!
//! Branches (`ClockOperationKind::name`):
//! - `BRANCH-OPERATION-KIND-SPELLING`: Condition: `self` is any closed `ClockOperationKind` variant (`WallClockSample`, `MonotonicSample`, `FreshnessWindowCheck`, or `RetryBackoffWait`). Decision: exhaustive `match` maps each variant to `"wall_clock_sample"`, `"monotonic_sample"`, `"freshness_window_check"`, or `"retry_backoff_wait"`. Dependency: none. Outcome: returns the variant's canonical `&'static str` spelling.
//!
//! Branches (`ClockOperationKind::tag`):
//! - `BRANCH-OPERATION-KIND-TAG`: Condition: `self` is any closed `ClockOperationKind` variant. Decision: exhaustive `match` maps `WallClockSample` to `1_u8`, `MonotonicSample` to `2_u8`, `FreshnessWindowCheck` to `3_u8`, and `RetryBackoffWait` to `4_u8`. Dependency: none. Outcome: returns the variant's distinct nonzero `u8` framing tag.
//!
//! Branches (`ClockOperationKind::from_tag`):
//! - `BRANCH-OPERATION-KIND-FROM-TAG-VALID`: Condition: `tag` lies within `1_u8..=4_u8`. Decision: exhaustive `match` admits the nonzero framing tag into its `ClockOperationKind` variant. Dependency: none. Outcome: returns `Ok(ClockOperationKind)`.
//! - `BRANCH-OPERATION-KIND-FROM-TAG-UNKNOWN`: Condition: `tag == 0_u8` or `tag > 4_u8`. Decision: rejects unrecognized operation framing tag fail-closed at the decode boundary. Dependency: none. Outcome: returns `Err(ClockDeclarationError::UnknownClockOperationKindTag { tag })`.
//!
//! Branches (`ClockOperationKind::is_read`):
//! - `BRANCH-OPERATION-KIND-IS-READ-TRUE`: Condition: `self` is `ClockOperationKind::WallClockSample`, `ClockOperationKind::MonotonicSample`, or `ClockOperationKind::FreshnessWindowCheck`. Decision: exhaustive `match` classifies direct synchronous no-deadline time-read operations as reads. Dependency: none. Outcome: returns `true`.
//! - `BRANCH-OPERATION-KIND-IS-READ-FALSE`: Condition: `self` is `ClockOperationKind::RetryBackoffWait`. Decision: exhaustive `match` classifies deadlined future-returning retry-backoff waits as non-read operations. Dependency: none. Outcome: returns `false`.
//!
//! Branches (`ClockAuthorityScope::name`):
//! - `BRANCH-AUTHORITY-SCOPE-SPELLING`: Condition: `self` is any closed `ClockAuthorityScope` variant (`WallClockReadOnly`, `MonotonicReadOnly`, `WallAndMonotonicReadOnly`, `MonotonicReadAndWait`, or `WallAndMonotonicReadAndWait`). Decision: exhaustive `match` maps each variant to `"wall_clock_read_only"`, `"monotonic_read_only"`, `"wall_and_monotonic_read_only"`, `"monotonic_read_and_wait"`, or `"wall_and_monotonic_read_and_wait"`. Dependency: none. Outcome: returns the variant's canonical `&'static str` spelling.
//!
//! Branches (`ClockAuthorityScope::from_name`):
//! - `BRANCH-AUTHORITY-SCOPE-FROM-NAME-VALID`: Condition: `spelling` equals one of the five canonical `ClockAuthorityScope::name` spellings. Decision: admits the boundary settings spelling into its unique `ClockAuthorityScope` variant. Dependency: none. Outcome: returns `Ok(ClockAuthorityScope)`.
//! - `BRANCH-AUTHORITY-SCOPE-FROM-NAME-UNKNOWN`: Condition: `spelling` matches no canonical `ClockAuthorityScope::name` spelling. Decision: rejects unrecognized authority-scope text fail-closed at the settings boundary. Dependency: none. Outcome: returns `Err(ClockDeclarationError::UnknownClockAuthorityScopeName)`.
//!
//! Branches (`ClockAuthorityScope::permits_operation`):
//! - `BRANCH-AUTHORITY-PERMITS-OPERATION-TRUE`: Condition: `(self, operation)` pairs `WallClockReadOnly` with `WallClockSample`; `MonotonicReadOnly` with `MonotonicSample`; `WallAndMonotonicReadOnly` with `WallClockSample`, `MonotonicSample`, or `FreshnessWindowCheck`; `MonotonicReadAndWait` with `MonotonicSample` or `RetryBackoffWait`; or `WallAndMonotonicReadAndWait` with any `ClockOperationKind` variant. Decision: exhaustive `match` over closed `(ClockAuthorityScope, ClockOperationKind)` confirms `self` grants `operation`. Dependency: none. Outcome: returns `true`.
//! - `BRANCH-AUTHORITY-PERMITS-OPERATION-FALSE`: Condition: `(self, operation)` falls outside `self`'s granted operation set. Decision: exhaustive `match` over closed `(ClockAuthorityScope, ClockOperationKind)` denies ungranted operation authority. Dependency: none. Outcome: returns `false`.
//!
//! Branches (`ClockAuthorityScope::permits_scope`):
//! - `BRANCH-AUTHORITY-PERMITS-SCOPE-TRUE`: Condition: every `ClockOperationKind` permitted by `requested` is also permitted by `self`. Decision: exhaustive `match` over `(self, requested)` confirms `requested` does not widen the handle's granted `ClockAuthorityScope`. Dependency: `ClockAuthorityScope::permits_operation`. Outcome: returns `true`.
//! - `BRANCH-AUTHORITY-PERMITS-SCOPE-FALSE`: Condition: `requested` permits at least one `ClockOperationKind` denied by `self`. Decision: exhaustive `match` over `(self, requested)` rejects scope widening beyond `self`. Dependency: `ClockAuthorityScope::permits_operation`. Outcome: returns `false`.
//!
//! Branches (`ClockEncodingVersion::name`):
//! - `BRANCH-ENCODING-VERSION-SPELLING`: Condition: `self` is any closed `ClockEncodingVersion` variant (`V1`). Decision: exhaustive `match` maps `V1` to `"v1"`. Dependency: none. Outcome: returns `"v1"`.
//!
//! Branches (`ClockEncodingVersion::tag`):
//! - `BRANCH-ENCODING-VERSION-TAG`: Condition: `self` is any closed `ClockEncodingVersion` variant. Decision: exhaustive `match` maps `V1` to `1_u8` without redefining existing versions as future variants are added. Dependency: none. Outcome: returns `1_u8`.
//!
//! Branches (`ClockEncodingVersion::from_tag`):
//! - `BRANCH-ENCODING-VERSION-FROM-TAG-VALID`: Condition: `tag == 1_u8` (an admitted retained `ClockEncodingVersion` framing byte). Decision: exhaustive `match` admits the retained version byte into `ClockEncodingVersion::V1`. Dependency: none. Outcome: returns `Ok(ClockEncodingVersion::V1)`.
//! - `BRANCH-ENCODING-VERSION-FROM-TAG-UNSUPPORTED`: Condition: `tag == 0_u8` or `tag > 1_u8`. Decision: refuses unrecognized or unretained encoding version byte fail-closed so receipt decoders surface a value refusal. Dependency: none. Outcome: returns `Err(ClockDeclarationError::UnsupportedEncodingVersion { version_tag: tag })`.
//!
//! Branches (`ClockFreshnessVerdict::name`):
//! - `BRANCH-FRESHNESS-VERDICT-SPELLING`: Condition: `self` is any closed `ClockFreshnessVerdict` variant (`FreshWithinWindow`, `StalePastWindow`, or `ClockRegressionDetected`). Decision: exhaustive `match` maps each variant to `"fresh_within_window"`, `"stale_past_window"`, or `"clock_regression_detected"`. Dependency: none. Outcome: returns the variant's canonical `&'static str` spelling.
//!
//! Branches (`ClockFreshnessVerdict::tag`):
//! - `BRANCH-FRESHNESS-VERDICT-TAG`: Condition: `self` is any closed `ClockFreshnessVerdict` variant. Decision: exhaustive `match` maps `FreshWithinWindow` to `1_u8`, `StalePastWindow` to `2_u8`, and `ClockRegressionDetected` to `3_u8`. Dependency: none. Outcome: returns the variant's distinct nonzero `u8` framing tag.
//!
//! Branches (`ClockFreshnessVerdict::from_tag`):
//! - `BRANCH-FRESHNESS-VERDICT-FROM-TAG-VALID`: Condition: `tag` lies within `1_u8..=3_u8`. Decision: exhaustive `match` admits the framing tag into its `ClockFreshnessVerdict` variant. Dependency: none. Outcome: returns `Ok(ClockFreshnessVerdict)`.
//! - `BRANCH-FRESHNESS-VERDICT-FROM-TAG-UNKNOWN`: Condition: `tag == 0_u8` or `tag > 3_u8`. Decision: rejects unrecognized freshness verdict tag fail-closed at the decode boundary. Dependency: none. Outcome: returns `Err(ClockDeclarationError::UnknownClockFreshnessVerdictTag { tag })`.
//!
//! Branches (`FreshnessWindowBounds::try_new`):
//! - `BRANCH-FRESHNESS-BOUNDS-ZERO-WINDOW`: Condition: `params.declared_window_millis < MIN_FRESHNESS_WINDOW_MILLIS` (`0_u64`). Decision: rejects zero `τ_soft` or `τ_wallet` freshness window. Dependency: none. Outcome: returns `Err(ClockDeclarationError::ZeroFreshnessWindow)`.
//! - `BRANCH-FRESHNESS-BOUNDS-EXCEEDS-MAXIMUM`: Condition: `params.declared_window_millis > MAX_REPRESENTABLE_CLOCK_MILLIS`. Decision: rejects freshness window exceeding non-negative signed-64-bit millisecond representation. Dependency: none. Outcome: returns `Err(ClockDeclarationError::FreshnessWindowExceedsMaximum { actual_millis: params.declared_window_millis, max_millis: MAX_REPRESENTABLE_CLOCK_MILLIS })`.
//! - `BRANCH-FRESHNESS-BOUNDS-ZERO-LOCAL-CAP`: Condition: `params.declared_window_millis` lies in `MIN_FRESHNESS_WINDOW_MILLIS..=MAX_REPRESENTABLE_CLOCK_MILLIS` and `params.stricter_local_cap_millis == Some(0_u64)`. Decision: rejects zero local client policy cap. Dependency: none. Outcome: returns `Err(ClockDeclarationError::ZeroLocalPolicyCap)`.
//! - `BRANCH-FRESHNESS-BOUNDS-LOOSER-LOCAL-CAP`: Condition: `params.declared_window_millis` lies in `MIN_FRESHNESS_WINDOW_MILLIS..=MAX_REPRESENTABLE_CLOCK_MILLIS` and `params.stricter_local_cap_millis` is `Some(cap)` with `cap > params.declared_window_millis`. Decision: refuses local policy cap loosening the deployment's declared freshness bound. Dependency: none. Outcome: returns `Err(ClockDeclarationError::LocalPolicyCapExceedsDeclaredWindow { local_cap_millis: cap, declared_window_millis: params.declared_window_millis })`.
//! - `BRANCH-FRESHNESS-BOUNDS-VALID`: Condition: `params.declared_window_millis` lies in `MIN_FRESHNESS_WINDOW_MILLIS..=MAX_REPRESENTABLE_CLOCK_MILLIS` and `params.stricter_local_cap_millis` is `None` or `Some(cap)` in `MIN_FRESHNESS_WINDOW_MILLIS..=params.declared_window_millis`. Decision: admits `declared_window_millis` and `stricter_local_cap_millis` into private fields of `FreshnessWindowBounds`. Dependency: none. Outcome: returns `Ok(FreshnessWindowBounds)`.
//!
//! Branches (`FreshnessWindowBounds::declared_window_millis`):
//! - `BRANCH-FRESHNESS-INSPECT-DECLARED`: Condition: `FreshnessWindowBounds` passed by copy. Decision: reads private `declared_window_millis`. Dependency: none. Outcome: returns `u64` (`MIN_FRESHNESS_WINDOW_MILLIS..=MAX_REPRESENTABLE_CLOCK_MILLIS`).
//!
//! Branches (`FreshnessWindowBounds::stricter_local_cap_millis`):
//! - `BRANCH-FRESHNESS-INSPECT-LOCAL-CAP`: Condition: `FreshnessWindowBounds` passed by copy. Decision: reads private `stricter_local_cap_millis`. Dependency: none. Outcome: returns `Option<u64>`.
//!
//! Branches (`FreshnessWindowBounds::effective_window_millis`):
//! - `BRANCH-FRESHNESS-EFFECTIVE-CAPPED`: Condition: `self.stricter_local_cap_millis` is `Some(cap)`. Decision: selects the stricter local client policy cap `cap` (`<= self.declared_window_millis`). Dependency: none. Outcome: returns `cap`.
//! - `BRANCH-FRESHNESS-EFFECTIVE-DECLARED`: Condition: `self.stricter_local_cap_millis` is `None`. Decision: uses `self.declared_window_millis` unchanged. Dependency: none. Outcome: returns `self.declared_window_millis`.
//!
//! Branches (`FreshnessWindowBounds::evaluate_freshness`):
//! - `BRANCH-EVALUATE-FRESHNESS-ZERO-UNIX-TIMESTAMP`: Condition: `params.require_nonzero_unix_anchor` is `true` and (`params.anchor_millis < MIN_WALL_CLOCK_UNIX_MILLIS` or `params.evaluated_millis < MIN_WALL_CLOCK_UNIX_MILLIS`). Decision: rejects zero wall-clock Unix timestamp prior to subtraction. Dependency: none. Outcome: returns `Err(ClockDeclarationError::ZeroWallClockTimestamp)`.
//! - `BRANCH-EVALUATE-FRESHNESS-TIMESTAMP-EXCEEDS-MAX`: Condition: zero-check passes and (`params.anchor_millis > MAX_REPRESENTABLE_CLOCK_MILLIS` or `params.evaluated_millis > MAX_REPRESENTABLE_CLOCK_MILLIS`). Decision: rejects timestamp exceeding `MAX_REPRESENTABLE_CLOCK_MILLIS` (`actual_millis` reporting `params.anchor_millis` when out of range, otherwise `params.evaluated_millis`). Dependency: none. Outcome: returns `Err(ClockDeclarationError::TimestampExceedsMaximum { actual_millis, max_millis: MAX_REPRESENTABLE_CLOCK_MILLIS })`.
//! - `BRANCH-EVALUATE-FRESHNESS-REGRESSION`: Condition: timestamps lie within bounds and `params.evaluated_millis.checked_sub(params.anchor_millis)` returns `None` (`params.evaluated_millis < params.anchor_millis`). Decision: detects backward clock regression and computes `delta_millis` via `params.anchor_millis.checked_sub(params.evaluated_millis)`. Dependency: `u64::checked_sub`. Outcome: returns `Ok(FreshnessEvaluation { verdict: ClockFreshnessVerdict::ClockRegressionDetected, delta_millis })`.
//! - `BRANCH-EVALUATE-FRESHNESS-WITHIN-WINDOW`: Condition: timestamps lie within bounds and `params.evaluated_millis.checked_sub(params.anchor_millis)` returns `Some(age_millis)` with `age_millis <= self.effective_window_millis()`. Decision: confirms the reading is current within the effective `τ_soft` or `τ_wallet` window. Dependency: `u64::checked_sub` and `FreshnessWindowBounds::effective_window_millis`. Outcome: returns `Ok(FreshnessEvaluation { verdict: ClockFreshnessVerdict::FreshWithinWindow, delta_millis: age_millis })`.
//! - `BRANCH-EVALUATE-FRESHNESS-STALE`: Condition: timestamps lie within bounds and `params.evaluated_millis.checked_sub(params.anchor_millis)` returns `Some(age_millis)` with `age_millis > self.effective_window_millis()`. Decision: classifies the view or assertion as stale past the effective `τ_soft` or `τ_wallet` window so callers fail closed under `XA-06`. Dependency: `u64::checked_sub` and `FreshnessWindowBounds::effective_window_millis`. Outcome: returns `Ok(FreshnessEvaluation { verdict: ClockFreshnessVerdict::StalePastWindow, delta_millis: age_millis })`.
//!
//! Branches (`FreshnessWindowBounds::compute_expiry_deadline`):
//! - `BRANCH-EXPIRY-DEADLINE-ANCHOR-EXCEEDS-MAX`: Condition: `anchor_millis > MAX_REPRESENTABLE_CLOCK_MILLIS`. Decision: rejects out-of-range anchor timestamp prior to addition. Dependency: none. Outcome: returns `Err(ClockDeclarationError::TimestampExceedsMaximum { actual_millis: anchor_millis, max_millis: MAX_REPRESENTABLE_CLOCK_MILLIS })`.
//! - `BRANCH-EXPIRY-DEADLINE-OVERFLOW`: Condition: `anchor_millis <= MAX_REPRESENTABLE_CLOCK_MILLIS` and `anchor_millis.checked_add(self.effective_window_millis())` returns `None` or a sum `> MAX_REPRESENTABLE_CLOCK_MILLIS`. Decision: refuses deadline wrap-around outside `0..=MAX_REPRESENTABLE_CLOCK_MILLIS`. Dependency: `u64::checked_add` and `FreshnessWindowBounds::effective_window_millis`. Outcome: returns `Err(ClockDeclarationError::TimestampArithmeticOverflow)`.
//! - `BRANCH-EXPIRY-DEADLINE-VALID`: Condition: `anchor_millis <= MAX_REPRESENTABLE_CLOCK_MILLIS` and `anchor_millis.checked_add(self.effective_window_millis())` returns `Some(deadline_millis)` with `deadline_millis <= MAX_REPRESENTABLE_CLOCK_MILLIS`. Decision: computes the checked expiry deadline timestamp. Dependency: `u64::checked_add` and `FreshnessWindowBounds::effective_window_millis`. Outcome: returns `Ok(deadline_millis)`.
//!
//! Branches (`RetryBackoffBounds::try_new`):
//! - `BRANCH-RETRY-BOUNDS-ZERO-DELAY`: Condition: `params.base_delay_millis < MIN_RETRY_DELAY_MILLIS` or `params.max_ceiling_millis < MIN_RETRY_DELAY_MILLIS`. Decision: rejects zero retry delay or zero backoff ceiling to prevent zero-wait busy-spin retry loops. Dependency: none. Outcome: returns `Err(ClockDeclarationError::ZeroRetryDelay)`.
//! - `BRANCH-RETRY-BOUNDS-CEILING-EXCEEDS-MAX`: Condition: both delays are `>= MIN_RETRY_DELAY_MILLIS` and `params.max_ceiling_millis > MAX_RETRY_CEILING_MILLIS` (`3_600_000`). Decision: rejects retry ceiling exceeding `MAX_RETRY_CEILING_MILLIS`. Dependency: none. Outcome: returns `Err(ClockDeclarationError::RetryCeilingExceedsMaximum { actual_millis: params.max_ceiling_millis, max_millis: MAX_RETRY_CEILING_MILLIS })`.
//! - `BRANCH-RETRY-BOUNDS-BASE-EXCEEDS-CEILING`: Condition: `params.max_ceiling_millis` lies in `MIN_RETRY_DELAY_MILLIS..=MAX_RETRY_CEILING_MILLIS` and `params.base_delay_millis > params.max_ceiling_millis`. Decision: rejects base delay exceeding the declared backoff ceiling. Dependency: none. Outcome: returns `Err(ClockDeclarationError::RetryBaseDelayExceedsCeiling { base_delay_millis: params.base_delay_millis, max_ceiling_millis: params.max_ceiling_millis })`.
//! - `BRANCH-RETRY-BOUNDS-INVALID-ATTEMPTS`: Condition: delays are valid and (`params.max_attempts == 0` or `params.max_attempts > MAX_RETRY_ATTEMPTS`). Decision: rejects empty or oversized retry attempt budget outside `1..=MAX_RETRY_ATTEMPTS`. Dependency: none. Outcome: returns `Err(ClockDeclarationError::InvalidRetryMaxAttempts { actual_attempts: params.max_attempts, max_attempts: MAX_RETRY_ATTEMPTS })`.
//! - `BRANCH-RETRY-BOUNDS-VALID`: Condition: `params.max_ceiling_millis` lies in `MIN_RETRY_DELAY_MILLIS..=MAX_RETRY_CEILING_MILLIS`, `params.base_delay_millis` lies in `MIN_RETRY_DELAY_MILLIS..=params.max_ceiling_millis`, and `params.max_attempts` lies in `1..=MAX_RETRY_ATTEMPTS`. Decision: admits bounded `XA-10` retry settings into private fields of `RetryBackoffBounds`. Dependency: none. Outcome: returns `Ok(RetryBackoffBounds)`.
//!
//! Branches (`RetryBackoffBounds::base_delay_millis`):
//! - `BRANCH-RETRY-INSPECT-BASE-DELAY`: Condition: `RetryBackoffBounds` passed by copy. Decision: reads private `base_delay_millis`. Dependency: none. Outcome: returns `u64`.
//!
//! Branches (`RetryBackoffBounds::max_ceiling_millis`):
//! - `BRANCH-RETRY-INSPECT-MAX-CEILING`: Condition: `RetryBackoffBounds` passed by copy. Decision: reads private `max_ceiling_millis`. Dependency: none. Outcome: returns `u64`.
//!
//! Branches (`RetryBackoffBounds::max_attempts`):
//! - `BRANCH-RETRY-INSPECT-MAX-ATTEMPTS`: Condition: `RetryBackoffBounds` passed by copy. Decision: reads private `max_attempts`. Dependency: none. Outcome: returns `u32`.
//!
//! Branches (`RetryBackoffBounds::compute_backoff_delay`):
//! - `BRANCH-COMPUTE-BACKOFF-ATTEMPT-EXCEEDED`: Condition: `params.attempt_index >= self.max_attempts`. Decision: refuses retry attempt at or past the declared `max_attempts` budget. Dependency: none. Outcome: returns `Err(ClockDeclarationError::RetryAttemptExceedsMaxAttempts { attempt_index: params.attempt_index, max_attempts: self.max_attempts })`.
//! - `BRANCH-COMPUTE-BACKOFF-JITTER-EXCEEDS-CEILING`: Condition: `params.attempt_index < self.max_attempts` and `params.jitter_millis > self.max_ceiling_millis`. Decision: refuses jitter component exceeding `self.max_ceiling_millis`. Dependency: none. Outcome: returns `Err(ClockDeclarationError::RetryJitterExceedsCeiling { jitter_millis: params.jitter_millis, max_ceiling_millis: self.max_ceiling_millis })`.
//! - `BRANCH-COMPUTE-BACKOFF-UNCAPPED`: Condition: `params.attempt_index < self.max_attempts`, `params.jitter_millis <= self.max_ceiling_millis`, `1_u64.checked_shl(params.attempt_index)` and `self.base_delay_millis.checked_mul(multiplier)` yield `Some(scaled)` with `scaled <= self.max_ceiling_millis`, and `scaled.checked_add(params.jitter_millis)` yields `Some(total)` with `total <= self.max_ceiling_millis`. Decision: computes exact exponential delay plus jitter below the `XA-10` ceiling using checked arithmetic. Dependency: `u64::checked_shl`, `u64::checked_mul`, and `u64::checked_add`. Outcome: returns `Ok(total)`.
//! - `BRANCH-COMPUTE-BACKOFF-CLAMPED-TO-CEILING`: Condition: `params.attempt_index < self.max_attempts`, `params.jitter_millis <= self.max_ceiling_millis`, and either exponential scaling (`checked_shl` / `checked_mul`) exceeds `self.max_ceiling_millis` or `clamped_scaled.checked_add(params.jitter_millis)` exceeds `self.max_ceiling_millis`. Decision: clamps exponential scaling at `self.max_ceiling_millis`, adds `params.jitter_millis` via `u64::checked_add`, and clamps the resulting sum at `self.max_ceiling_millis` so `XA-10` retry cadence never exceeds the declared ceiling. Dependency: `u64::checked_shl`, `u64::checked_mul`, `u64::checked_add`, and `Ord::min`. Outcome: returns `Ok(self.max_ceiling_millis)`.
//!
//! Branches (`ClockRequestForm::operation_kind`):
//! - `BRANCH-REQUEST-FORM-OPERATION-KIND`: Condition: `self` is any closed `ClockRequestForm` variant (`WallClockSample`, `MonotonicSample`, `FreshnessWindowCheck`, or `RetryBackoffWait`). Decision: exhaustive `match` maps each input form descriptor to its corresponding `ClockOperationKind`. Dependency: none. Outcome: returns `ClockOperationKind`.
//!
//! Branches (`ClockRequestForm::is_read`):
//! - `BRANCH-REQUEST-FORM-IS-READ-TRUE`: Condition: `self` is `ClockRequestForm::WallClockSample`, `ClockRequestForm::MonotonicSample`, or `ClockRequestForm::FreshnessWindowCheck(_)`. Decision: delegates to `self.operation_kind().is_read()` to classify direct synchronous no-deadline time-read forms as reads. Dependency: `ClockRequestForm::operation_kind` and `ClockOperationKind::is_read`. Outcome: returns `true`.
//! - `BRANCH-REQUEST-FORM-IS-READ-FALSE`: Condition: `self` is `ClockRequestForm::RetryBackoffWait(_)`. Decision: delegates to `self.operation_kind().is_read()` to classify deadlined retry-wait forms as non-read operations. Dependency: `ClockRequestForm::operation_kind` and `ClockOperationKind::is_read`. Outcome: returns `false`.
//!
//! Branches (`ClockRequestForm::expected_output_form`):
//! - `BRANCH-REQUEST-FORM-EXPECTED-OUTPUT`: Condition: `self` is any closed `ClockRequestForm` variant. Decision: exhaustive `match` maps `WallClockSample` to `ClockTimestampForm::WallClock`, `MonotonicSample` to `ClockTimestampForm::Monotonic`, `FreshnessWindowCheck(bounds)` to `ClockTimestampForm::FreshnessEvaluated(bounds)`, and `RetryBackoffWait(bounds)` to `ClockTimestampForm::RetryWindowCompleted(bounds)`, inheriting bound descriptors from `CLOCK_REQUEST_INPUT_SLOT` into `CLOCK_TIMESTAMP_OUTPUT_SLOT`. Dependency: none. Outcome: returns `ClockTimestampForm`.
//!
//! Branches (`ClockTimestampForm::operation_kind`):
//! - `BRANCH-TIMESTAMP-FORM-OPERATION-KIND`: Condition: `self` is any closed `ClockTimestampForm` variant (`WallClock`, `Monotonic`, `FreshnessEvaluated`, or `RetryWindowCompleted`). Decision: exhaustive `match` maps each output form descriptor to its corresponding `ClockOperationKind`. Dependency: none. Outcome: returns `ClockOperationKind`.
//!
//! Branches (`ClockDeclaration::try_new`):
//! - `BRANCH-DECLARATION-EMPTY-FORMS`: Condition: `params.accepted_request_forms.is_empty()`. Decision: rejects vacuous member declaration accepting zero input request forms. Dependency: none. Outcome: returns `Err(ClockDeclarationError::EmptyAcceptedRequestForms)`.
//! - `BRANCH-DECLARATION-FORMS-EXCEED-MAX`: Condition: `params.accepted_request_forms.len() > MAX_DECLARED_CLOCK_FORMS` (`16`). Decision: rejects member declaration exceeding `MAX_DECLARED_CLOCK_FORMS`. Dependency: none. Outcome: returns `Err(ClockDeclarationError::AcceptedRequestFormsExceedMaximum { actual_count: params.accepted_request_forms.len(), max_count: MAX_DECLARED_CLOCK_FORMS })`.
//! - `BRANCH-DECLARATION-FORM-EXCEEDS-AUTHORITY-SCOPE`: Condition: `params.accepted_request_forms.len()` lies in `1..=MAX_DECLARED_CLOCK_FORMS` and at least one `form` in the `BTreeSet` satisfies `!params.granted_authority_scope.permits_operation(form.operation_kind())`. Decision: refuses declaration advertising an accepted request form outside the handle's `granted_authority_scope`. Dependency: `ClockRequestForm::operation_kind` and `ClockAuthorityScope::permits_operation`. Outcome: returns `Err(ClockDeclarationError::AcceptedFormExceedsAuthorityScope { granted_scope: params.granted_authority_scope, offending_operation: form.operation_kind() })`.
//! - `BRANCH-DECLARATION-POST-ADMISSION-FLAG-FALSE`: Condition: `params.accepted_request_forms` is valid and within `params.granted_authority_scope`, and `!params.can_raise_post_admission_refusal_or_failure`. Decision: refuses declaration omitting post-admission runtime refusal or failure capability on a process-boundary clock adapter (where direct time reads can still fail on out-of-range or pre-epoch OS readings and retry waits are deadline-bounded). Dependency: none. Outcome: returns `Err(ClockDeclarationError::PostAdmissionFailureFlagRequired)`.
//! - `BRANCH-DECLARATION-VALID@v2`: Condition: `params.accepted_request_forms.len()` lies in `1..=MAX_DECLARED_CLOCK_FORMS`, every form's `operation_kind()` in the canonically ordered `BTreeSet` is permitted by `params.granted_authority_scope`, and `params.can_raise_post_admission_refusal_or_failure` is `true`. Decision: admits `identifier`, `granted_authority_scope`, `accepted_request_forms`, and `can_raise_post_admission_refusal_or_failure` into `ClockDeclaration`. Dependency: `ClockRequestForm::operation_kind` and `ClockAuthorityScope::permits_operation`. Outcome: returns `Ok(ClockDeclaration)`.
//!
//! Branches (`ClockDeclaration::identifier`):
//! - `BRANCH-DECLARATION-INSPECT-IDENTIFIER`: Condition: `ClockDeclaration` borrowed by shared reference. Decision: reads `identifier` by copy. Dependency: none. Outcome: returns `ClockIdentifier`.
//!
//! Branches (`ClockDeclaration::granted_authority_scope`):
//! - `BRANCH-DECLARATION-INSPECT-AUTHORITY-SCOPE`: Condition: `ClockDeclaration` borrowed by shared reference. Decision: reads `granted_authority_scope` by copy. Dependency: none. Outcome: returns `ClockAuthorityScope`.
//!
//! Branches (`ClockDeclaration::accepted_request_forms`):
//! - `BRANCH-DECLARATION-INSPECT-ACCEPTED-FORMS@v2`: Condition: `ClockDeclaration` borrowed by shared reference. Decision: borrows the private canonically ordered `accepted_request_forms` `BTreeSet` in place. Dependency: none. Outcome: returns `&BTreeSet<ClockRequestForm>`.
//!
//! Branches (`ClockDeclaration::accepts_request_form`):
//! - `BRANCH-DECLARATION-ACCEPTS-FORM-TRUE`: Condition: `self.accepted_request_forms.contains(&form)` finds `form`. Decision: confirms `self` declares acceptance of `form` on `CLOCK_REQUEST_INPUT_SLOT`. Dependency: `BTreeSet::contains`. Outcome: returns `true`.
//! - `BRANCH-DECLARATION-ACCEPTS-FORM-FALSE`: Condition: `self.accepted_request_forms.contains(&form)` finds no matching entry. Decision: reports `form` is not accepted by `self`. Dependency: `BTreeSet::contains`. Outcome: returns `false`.
//!
//! Branches (`ClockDeclaration::performs_irreversible_effect`):
//! - `BRANCH-DECLARATION-NO-IRREVERSIBLE-EFFECT`: Condition: `ClockDeclaration` borrowed by shared reference. Decision: reports that clock sampling and cancel-safe retry waits perform zero irreversible side effects, require zero store custody, and remain safe to repeat across crashes. Dependency: none. Outcome: returns `false`.
//!
//! Branches (`ClockDeclaration::has_inner_family_selections`):
//! - `BRANCH-DECLARATION-NO-INNER-SELECTIONS`: Condition: `ClockDeclaration` borrowed by shared reference. Decision: reports that `clock-port` members invoke zero inner family selections. Dependency: none. Outcome: returns `false`.
//!
//! Branches (`ClockDeclaration::can_raise_post_admission_refusal_or_failure`):
//! - `BRANCH-DECLARATION-INSPECT-POST-ADMISSION-FAILURE`: Condition: `ClockDeclaration` borrowed by shared reference. Decision: reads `can_raise_post_admission_refusal_or_failure` by copy. Dependency: none. Outcome: returns `true`.
//!
//! Branches (`ClockRequestProduct::encode`):
//! - `BRANCH-REQUEST-ENCODE-OPERATION-MISMATCH`: Condition: `params.form.operation_kind()` differs from `params.view`'s operation kind. Decision: rejects mismatched request form and typed view before encoding. Dependency: `ClockRequestForm::operation_kind`. Outcome: returns `Err(ClockDeclarationError::FormViewOperationMismatch { form_operation, view_operation })`.
//! - `BRANCH-REQUEST-ENCODE-ZERO-UNIX-ANCHOR`: Condition: `params.form` is `FreshnessWindowCheck(_)` and `params.view` is `FreshnessWindowCheck { anchor_millis, require_nonzero_unix_anchor: true }` with `anchor_millis < MIN_WALL_CLOCK_UNIX_MILLIS`. Decision: rejects zero wall-clock Unix anchor timestamp. Dependency: none. Outcome: returns `Err(ClockDeclarationError::ZeroWallClockTimestamp)`.
//! - `BRANCH-REQUEST-ENCODE-ANCHOR-EXCEEDS-MAX`: Condition: `params.form` is `FreshnessWindowCheck(_)` and `params.view` is `FreshnessWindowCheck { anchor_millis, .. }` with `anchor_millis > MAX_REPRESENTABLE_CLOCK_MILLIS`. Decision: rejects anchor timestamp exceeding `MAX_REPRESENTABLE_CLOCK_MILLIS`. Dependency: none. Outcome: returns `Err(ClockDeclarationError::TimestampExceedsMaximum { actual_millis: anchor_millis, max_millis: MAX_REPRESENTABLE_CLOCK_MILLIS })`.
//! - `BRANCH-REQUEST-ENCODE-INVALID-BACKOFF-PARAMS`: Condition: `params.form` is `RetryBackoffWait(bounds)`, `params.view` is `RetryBackoffWait { attempt_index, jitter_millis, .. }`, and `bounds.compute_backoff_delay(RetryBackoffDelayParams { attempt_index, jitter_millis })` returns `Err(error)`. Decision: propagates the retry-attempt or jitter bound validation error before encoding. Dependency: `RetryBackoffBounds::compute_backoff_delay`. Outcome: returns `Err(error)`.
//! - `BRANCH-REQUEST-ENCODE-BACKOFF-MISMATCH`: Condition: `params.form` is `RetryBackoffWait(bounds)`, `bounds.compute_backoff_delay(RetryBackoffDelayParams { attempt_index, jitter_millis })` returns `Ok(expected_wait_millis)`, and `computed_wait_millis != expected_wait_millis`. Decision: refuses non-conforming `XA-10` retry wait differing from checked ceiling-clamped backoff arithmetic. Dependency: `RetryBackoffBounds::compute_backoff_delay`. Outcome: returns `Err(ClockDeclarationError::ComputedBackoffMismatch { expected_wait_millis, actual_wait_millis: computed_wait_millis })`.
//! - `BRANCH-REQUEST-ENCODE-VALID`: Condition: `params.view` matches `params.form` and satisfies all anchor or `XA-10` backoff invariants. Decision: serializes canonical `ClockEncodingVersion::V1` bytes (`CLOCK_REQUEST_DOMAIN_MAGIC`, `ClockEncodingVersion::V1.tag()`, `params.form.operation_kind().tag()`, and little-endian form bounds and view fields: `4` B for `WallClockSample` and `MonotonicSample`, `30` B for `FreshnessWindowCheck`, `44` B for `RetryBackoffWait`) into private `ClockRequestProduct` fields. Dependency: `ClockEncodingVersion::tag`, `ClockOperationKind::tag`, and `RetryBackoffBounds::compute_backoff_delay`. Outcome: returns `Ok(ClockRequestProduct)`.
//!
//! Branches (`ClockRequestProduct::form`):
//! - `BRANCH-REQUEST-PRODUCT-INSPECT-FORM`: Condition: `ClockRequestProduct` borrowed by shared reference. Decision: reads private `form` by copy. Dependency: none. Outcome: returns `ClockRequestForm`.
//!
//! Branches (`ClockRequestProduct::encoded_byte_length`):
//! - `BRANCH-REQUEST-PRODUCT-ENCODED-LENGTH`: Condition: `ClockRequestProduct` borrowed by shared reference. Decision: reads `self.encoding.len()` without exposing mutable byte access. Dependency: `Vec::len`. Outcome: returns `usize`.
//!
//! Branches (`ClockRequestProduct::decode_receipt`):
//! - `BRANCH-REQUEST-DECODE-FORM-MISMATCH`: Condition: `self.form != accepted_form`. Decision: refuses wrapper whose form descriptor differs from `accepted_form` prior to byte parsing. Dependency: `PartialEq::eq`. Outcome: returns `Err(ClockDeclarationError::RequestFormDescriptorMismatch { expected: accepted_form, actual: self.form })`.
//! - `BRANCH-REQUEST-DECODE-EXCEEDS-MAX-LENGTH`: Condition: `self.form == accepted_form` and `self.encoding.len() > MAX_CLOCK_PRODUCT_ENCODING_BYTE_LENGTH` (`256`). Decision: enforces pre-parse buffer bound ahead of header inspection. Dependency: `Vec::len`. Outcome: returns `Err(ClockDeclarationError::EncodingExceedsMaxByteLength { actual_byte_length: self.encoding.len(), max_byte_length: MAX_CLOCK_PRODUCT_ENCODING_BYTE_LENGTH })`.
//! - `BRANCH-REQUEST-DECODE-TRUNCATED-HEADER`: Condition: `self.form == accepted_form` and `self.encoding.len() < CLOCK_PRODUCT_HEADER_BYTE_LENGTH` (`4`). Decision: rejects buffer shorter than the `4`-byte canonical header. Dependency: `Vec::len`. Outcome: returns `Err(ClockDeclarationError::TruncatedProductHeader { actual_byte_length: self.encoding.len() })`.
//! - `BRANCH-REQUEST-DECODE-INVALID-MAGIC`: Condition: header length lies in `4..=MAX_CLOCK_PRODUCT_ENCODING_BYTE_LENGTH` and `self.encoding[0..2] != CLOCK_REQUEST_DOMAIN_MAGIC` (`*b"CR"`). Decision: rejects cross-slot or corrupt domain magic prefix. Dependency: none. Outcome: returns `Err(ClockDeclarationError::InvalidDomainMagic { actual_magic })`.
//! - `BRANCH-REQUEST-DECODE-UNSUPPORTED-VERSION`: Condition: domain magic matches `CLOCK_REQUEST_DOMAIN_MAGIC` and `ClockEncodingVersion::from_tag(self.encoding[2])` returns `Err(ClockDeclarationError::UnsupportedEncodingVersion { version_tag })`. Decision: refuses unrecognized or unretained encoding version fail-closed so callers surface a `ValueRefusal`. Dependency: `ClockEncodingVersion::from_tag`. Outcome: returns `Err(ClockDeclarationError::UnsupportedEncodingVersion { version_tag })`.
//! - `BRANCH-REQUEST-DECODE-OPERATION-TAG-OR-LENGTH-INVALID`: Condition: `ClockEncodingVersion::V1` admitted, and either `ClockOperationKind::from_tag(self.encoding[3])` fails (`UnknownClockOperationKindTag`), decoded `ClockOperationKind != accepted_form.operation_kind()` (`EncodedFormBoundsMismatch`), or `self.encoding.len()` differs from `accepted_form`'s exact `V1` frame byte length (`4`, `4`, `30`, or `44` bytes; `InvalidFrameByteLength`). Decision: refuses malformed operation tag, mismatched operation kind, truncated payload, or trailing unparsed bytes. Dependency: `ClockOperationKind::from_tag` and `ClockRequestForm::operation_kind`. Outcome: returns the corresponding `Err(ClockDeclarationError)`.
//! - `BRANCH-REQUEST-DECODE-CANONICAL-BOUNDS-INVALID`: Condition: `V1` header and exact frame length match `accepted_form`, and payload framing inspection detects a boolean flag byte `> 1_u8` (`InvalidBooleanFlagByte`), a non-zero disabled local-cap field when `has_local_cap == 0_u8` (`NonCanonicalDisabledCapField`), or encoded form bounds differing from `accepted_form` (`EncodedFormBoundsMismatch`).
//!   Decision: rejects non-canonical flag/padding bytes or mismatched embedded form bounds before semantic view construction. Dependency: `FreshnessWindowBounds::try_new` and `RetryBackoffBounds::try_new`. Outcome: returns the corresponding `Err(ClockDeclarationError)`.
//! - `BRANCH-REQUEST-DECODE-SEMANTIC-PAYLOAD-INVALID`: Condition: `V1` header, exact frame length, and canonical form bounds match `accepted_form`, and semantic validation detects an out-of-range anchor timestamp (`ZeroWallClockTimestamp` or `TimestampExceedsMaximum`), out-of-range retry parameters (`RetryAttemptExceedsMaxAttempts` or `RetryJitterExceedsCeiling`), or `computed_wait_millis != expected_wait_millis` (`ComputedBackoffMismatch`).
//!   Decision: rejects out-of-bounds request timestamps or non-conforming `XA-10` backoff wait durations. Dependency: `RetryBackoffBounds::compute_backoff_delay`. Outcome: returns the corresponding `Err(ClockDeclarationError)`.
//! - `BRANCH-REQUEST-DECODE-VALID`: Condition: `self.form == accepted_form`, canonical `V1` header and exact frame length match, embedded bounds equal `accepted_form`, and all anchor or `XA-10` backoff invariants hold. Decision: reconstructs `ClockRequestView` exposing the exact properties `accepted_form` declares. Dependency: `ClockEncodingVersion::from_tag`, `ClockOperationKind::from_tag`, and `RetryBackoffBounds::compute_backoff_delay`. Outcome: returns `Ok(ClockRequestView)`.
//!
//! Branches (`ClockTimestampProduct::encode`):
//! - `BRANCH-TIMESTAMP-ENCODE-OPERATION-MISMATCH`: Condition: `params.form.operation_kind()` differs from `params.view`'s operation kind. Decision: rejects mismatched timestamp form and typed view before encoding. Dependency: `ClockTimestampForm::operation_kind`. Outcome: returns `Err(ClockDeclarationError::FormViewOperationMismatch { form_operation, view_operation })`.
//! - `BRANCH-TIMESTAMP-ENCODE-WALL-OR-MONOTONIC-OUT-OF-BOUNDS`: Condition: `params.view` is `WallClock { unix_millis }` with `unix_millis < MIN_WALL_CLOCK_UNIX_MILLIS` (`ZeroWallClockTimestamp`) or `unix_millis > MAX_REPRESENTABLE_CLOCK_MILLIS` (`TimestampExceedsMaximum`), or `Monotonic { monotonic_millis }` with `monotonic_millis > MAX_REPRESENTABLE_CLOCK_MILLIS` (`TimestampExceedsMaximum`). Decision: refuses zero wall-clock timestamp or reading exceeding `MAX_REPRESENTABLE_CLOCK_MILLIS`. Dependency: none. Outcome: returns the corresponding `Err(ClockDeclarationError)`.
//! - `BRANCH-TIMESTAMP-ENCODE-FRESHNESS-INVALID`: Condition: `params.form` is `FreshnessEvaluated(bounds)`, `params.view` is `FreshnessEvaluated { anchor_millis, evaluated_unix_millis, evaluated_monotonic_millis, require_nonzero_unix_anchor, evaluation }`, and either `evaluated_unix_millis < MIN_WALL_CLOCK_UNIX_MILLIS` (`ZeroWallClockTimestamp`), `evaluated_unix_millis > MAX_REPRESENTABLE_CLOCK_MILLIS` or `evaluated_monotonic_millis > MAX_REPRESENTABLE_CLOCK_MILLIS` (`TimestampExceedsMaximum`), `bounds.evaluate_freshness(EvaluateFreshnessParams { anchor_millis, evaluated_millis, require_nonzero_unix_anchor })` (using `evaluated_unix_millis` when `require_nonzero_unix_anchor` is `true` and `evaluated_monotonic_millis` when `false`) returns `Err(error)`, or `evaluation != expected_evaluation` (`FreshnessEvaluationMismatch`).
//!   Decision: rejects out-of-range timestamps or inconsistent `XA-06` freshness verdict before encoding. Dependency: `FreshnessWindowBounds::evaluate_freshness`. Outcome: returns the corresponding `Err(ClockDeclarationError)`.
//! - `BRANCH-TIMESTAMP-ENCODE-RETRY-OUT-OF-BOUNDS-OR-OVERFLOW`: Condition: `params.form` is `RetryWindowCompleted(bounds)`, `params.view` is `RetryWindowCompleted { started_monotonic_millis, completed_monotonic_millis, waited_millis }`, and either `started_monotonic_millis > MAX_REPRESENTABLE_CLOCK_MILLIS` or `completed_monotonic_millis > MAX_REPRESENTABLE_CLOCK_MILLIS` (`TimestampExceedsMaximum`), `waited_millis < MIN_RETRY_DELAY_MILLIS` or `waited_millis > bounds.max_ceiling_millis()` (`RetryWaitOutOfBounds`), or `started_monotonic_millis.checked_add(waited_millis)` returns `None` or `> MAX_REPRESENTABLE_CLOCK_MILLIS` (`TimestampArithmeticOverflow`).
//!   Decision: refuses out-of-range retry timestamps, wait outside `1..=max_ceiling_millis`, or `u64` addition overflow. Dependency: `u64::checked_add` and `RetryBackoffBounds::max_ceiling_millis`. Outcome: returns the corresponding `Err(ClockDeclarationError)`.
//! - `BRANCH-TIMESTAMP-ENCODE-COMPLETION-REGRESSION`: Condition: `params.form` is `RetryWindowCompleted(bounds)`, retry inputs lie within bounds, `started_monotonic_millis.checked_add(waited_millis)` returns `Some(min_expected_millis)` (`<= MAX_REPRESENTABLE_CLOCK_MILLIS`), and `completed_monotonic_millis < min_expected_millis`. Decision: refuses regressed post-wait monotonic reading falling below `started_monotonic_millis + waited_millis`. Dependency: `u64::checked_add`. Outcome: returns `Err(ClockDeclarationError::MonotonicCompletionRegression { min_expected_millis, actual_completed_millis: completed_monotonic_millis })`.
//! - `BRANCH-TIMESTAMP-ENCODE-VALID`: Condition: `params.view` matches `params.form` and satisfies all timestamp, `XA-06` freshness, and checked-addition `XA-10` retry-completion invariants. Decision: serializes canonical `ClockEncodingVersion::V1` bytes (`CLOCK_TIMESTAMP_DOMAIN_MAGIC`, `ClockEncodingVersion::V1.tag()`, `params.form.operation_kind().tag()`, and little-endian form bounds and view fields: `12` B for `WallClock` and `Monotonic`, `55` B for `FreshnessEvaluated`, `48` B for `RetryWindowCompleted`) into private `ClockTimestampProduct` fields. Dependency: `ClockEncodingVersion::tag`, `ClockOperationKind::tag`, `ClockFreshnessVerdict::tag`, `FreshnessWindowBounds::evaluate_freshness`, and `u64::checked_add`. Outcome: returns `Ok(ClockTimestampProduct)`.
//!
//! Branches (`ClockTimestampProduct::form`):
//! - `BRANCH-TIMESTAMP-PRODUCT-INSPECT-FORM`: Condition: `ClockTimestampProduct` borrowed by shared reference. Decision: reads private `form` by copy. Dependency: none. Outcome: returns `ClockTimestampForm`.
//!
//! Branches (`ClockTimestampProduct::encoded_byte_length`):
//! - `BRANCH-TIMESTAMP-PRODUCT-ENCODED-LENGTH`: Condition: `ClockTimestampProduct` borrowed by shared reference. Decision: reads `self.encoding.len()` without exposing mutable byte access. Dependency: `Vec::len`. Outcome: returns `usize`.
//!
//! Branches (`ClockTimestampProduct::decode_receipt`):
//! - `BRANCH-TIMESTAMP-DECODE-FORM-MISMATCH`: Condition: `self.form != accepted_form`. Decision: refuses wrapper whose form descriptor differs from `accepted_form` prior to byte parsing. Dependency: `PartialEq::eq`. Outcome: returns `Err(ClockDeclarationError::TimestampFormDescriptorMismatch { expected: accepted_form, actual: self.form })`.
//! - `BRANCH-TIMESTAMP-DECODE-EXCEEDS-MAX-LENGTH`: Condition: `self.form == accepted_form` and `self.encoding.len() > MAX_CLOCK_PRODUCT_ENCODING_BYTE_LENGTH` (`256`). Decision: enforces pre-parse buffer bound ahead of header inspection. Dependency: `Vec::len`. Outcome: returns `Err(ClockDeclarationError::EncodingExceedsMaxByteLength { actual_byte_length: self.encoding.len(), max_byte_length: MAX_CLOCK_PRODUCT_ENCODING_BYTE_LENGTH })`.
//! - `BRANCH-TIMESTAMP-DECODE-TRUNCATED-HEADER`: Condition: `self.form == accepted_form` and `self.encoding.len() < CLOCK_PRODUCT_HEADER_BYTE_LENGTH` (`4`). Decision: rejects buffer shorter than the `4`-byte canonical header. Dependency: `Vec::len`. Outcome: returns `Err(ClockDeclarationError::TruncatedProductHeader { actual_byte_length: self.encoding.len() })`.
//! - `BRANCH-TIMESTAMP-DECODE-INVALID-MAGIC`: Condition: header length lies in `4..=MAX_CLOCK_PRODUCT_ENCODING_BYTE_LENGTH` and `self.encoding[0..2] != CLOCK_TIMESTAMP_DOMAIN_MAGIC` (`*b"CT"`). Decision: rejects cross-slot or corrupt domain magic prefix. Dependency: none. Outcome: returns `Err(ClockDeclarationError::InvalidDomainMagic { actual_magic })`.
//! - `BRANCH-TIMESTAMP-DECODE-UNSUPPORTED-VERSION`: Condition: domain magic matches `CLOCK_TIMESTAMP_DOMAIN_MAGIC` and `ClockEncodingVersion::from_tag(self.encoding[2])` returns `Err(ClockDeclarationError::UnsupportedEncodingVersion { version_tag })`. Decision: refuses unrecognized or unretained encoding version fail-closed so callers surface a `ValueRefusal`. Dependency: `ClockEncodingVersion::from_tag`. Outcome: returns `Err(ClockDeclarationError::UnsupportedEncodingVersion { version_tag })`.
//! - `BRANCH-TIMESTAMP-DECODE-OPERATION-TAG-OR-LENGTH-INVALID`: Condition: `ClockEncodingVersion::V1` admitted, and either `ClockOperationKind::from_tag(self.encoding[3])` fails (`UnknownClockOperationKindTag`), decoded `ClockOperationKind != accepted_form.operation_kind()` (`EncodedFormBoundsMismatch`), or `self.encoding.len()` differs from `accepted_form`'s exact `V1` frame byte length (`12`, `12`, `55`, or `48` bytes; `InvalidFrameByteLength`). Decision: refuses malformed operation tag, mismatched operation kind, truncated payload, or trailing unparsed bytes. Dependency: `ClockOperationKind::from_tag` and `ClockTimestampForm::operation_kind`. Outcome: returns the corresponding `Err(ClockDeclarationError)`.
//! - `BRANCH-TIMESTAMP-DECODE-CANONICAL-BOUNDS-INVALID`: Condition: `V1` header and exact frame length match `accepted_form`, and payload framing inspection detects a boolean flag byte `> 1_u8` (`InvalidBooleanFlagByte`), a non-zero disabled local-cap field when `has_local_cap == 0_u8` (`NonCanonicalDisabledCapField`), encoded form bounds differing from `accepted_form` (`EncodedFormBoundsMismatch`), or an unrecognized verdict tag (`UnknownClockFreshnessVerdictTag`).
//!   Decision: rejects non-canonical flag/padding bytes, mismatched embedded form bounds, or unknown verdict tags before semantic view construction. Dependency: `FreshnessWindowBounds::try_new`, `RetryBackoffBounds::try_new`, and `ClockFreshnessVerdict::from_tag`. Outcome: returns the corresponding `Err(ClockDeclarationError)`.
//! - `BRANCH-TIMESTAMP-DECODE-SEMANTIC-PAYLOAD-INVALID`: Condition: `V1` header, exact frame length, canonical form bounds, and verdict tag match `accepted_form`, and semantic validation detects an out-of-range wall-clock or monotonic timestamp (`ZeroWallClockTimestamp` or `TimestampExceedsMaximum`), a mismatched recomputed `XA-06` freshness evaluation (`FreshnessEvaluationMismatch`), an out-of-bounds retry wait (`RetryWaitOutOfBounds`), `started_monotonic_millis.checked_add(waited_millis)` overflow (`TimestampArithmeticOverflow`), or `completed_monotonic_millis < min_expected_millis` (`MonotonicCompletionRegression`).
//!   Decision: rejects forged, overflowing, regressed, or out-of-bounds timestamp payload values. Dependency: `FreshnessWindowBounds::evaluate_freshness` and `u64::checked_add`. Outcome: returns the corresponding `Err(ClockDeclarationError)`.
//! - `BRANCH-TIMESTAMP-DECODE-VALID`: Condition: `self.form == accepted_form`, canonical `V1` header and exact frame length match, embedded bounds equal `accepted_form`, and all timestamp, recomputed `XA-06` freshness, and checked-addition `XA-10` retry-completion invariants hold. Decision: reconstructs `ClockTimestampView` exposing the exact properties `accepted_form` declares. Dependency: `ClockEncodingVersion::from_tag`, `ClockOperationKind::from_tag`, `ClockFreshnessVerdict::from_tag`, `FreshnessWindowBounds::evaluate_freshness`, and `u64::checked_add`. Outcome: returns `Ok(ClockTimestampView)`.
//!
//! Branches (`ClockDeclarationError::fmt` for `std::fmt::Display`):
//! - `BRANCH-CLOCK-DECLARATION-ERROR-DISPLAY`: Condition: any `ClockDeclarationError` variant formatted via `std::fmt::Display`. Decision: exhaustive `match` formats secret-free diagnostics-only failure context rendering closed identifiers via `ClockAuthorityScope::name`, `ClockOperationKind::name`, and `ClockFreshnessVerdict::name` (never used for admission, comparison, keying, or persistence). Dependency: `ClockAuthorityScope::name`, `ClockOperationKind::name`, `ClockFreshnessVerdict::name`, and `std::fmt::Formatter::write_fmt`. Outcome: writes the diagnostic summary and returns `std::fmt::Result`.
//!
//! Branches (`ClockDeclarationError::source` for `std::error::Error`):
//! - `BRANCH-CLOCK-DECLARATION-ERROR-SOURCE-NONE`: Condition: any `ClockDeclarationError` variant inspected via `std::error::Error::source`. Decision: reports no nested underlying error cause. Dependency: none. Outcome: returns `None`.
//!
//! Branches (canonical closed-set ordering across `ClockIdentifier`, `ClockOperationKind`, `ClockAuthorityScope`, `ClockEncodingVersion`, `ClockFreshnessVerdict`, `ClockRequestForm`, and `ClockTimestampForm`):
//! - `BRANCH-CLOSED-SET-ORDER`: Condition: closed-set members of `ClockIdentifier`, `ClockOperationKind`, `ClockAuthorityScope`, `ClockEncodingVersion`, `ClockFreshnessVerdict`, `ClockRequestForm`, or `ClockTimestampForm` are compared via `PartialOrd`/`Ord` or collected into `BTreeSet`. Decision: derived `Ord` orders every closed set strictly in ascending declaration (and `tag` where present) order matching its `ALL` slice or parameterized bound tuple. Dependency: none. Outcome: `ALL` is strictly ascending under `Ord` and collecting reversed `ALL` into `BTreeSet` reproduces `ALL`.

mod bounds_and_declaration;
mod error_impl;
mod interface;
mod interface_error;
#[cfg(any(test, feature = "test-support"))]
mod mock;
#[cfg(any(test, feature = "test-support"))]
mod mock_generators;
#[cfg(any(test, feature = "test-support"))]
mod mock_malformed_generators;
mod request_product;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_bounds_and_declaration;
#[cfg(test)]
mod test_forms_and_declaration;
#[cfg(test)]
mod test_generators_and_errors;
#[cfg(test)]
mod test_request_product;
#[cfg(test)]
mod test_timestamp_decode;
#[cfg(test)]
mod test_timestamp_product;
mod timestamp_product;

pub use self::interface::{
    CLOCK_PRODUCT_HEADER_BYTE_LENGTH, CLOCK_REQUEST_DOMAIN_MAGIC, CLOCK_REQUEST_INPUT_SLOT,
    CLOCK_TIMESTAMP_DOMAIN_MAGIC, CLOCK_TIMESTAMP_OUTPUT_SLOT, ClockAuthorityScope,
    ClockDeclaration, ClockDeclarationConstructorParams, ClockEncodingVersion,
    ClockFreshnessVerdict, ClockIdentifier, ClockOperationKind, ClockRequestForm,
    ClockRequestProduct, ClockRequestView, ClockStagePlanParams, ClockTimestampForm,
    ClockTimestampProduct, ClockTimestampView, EncodeClockRequestParams,
    EncodeClockTimestampParams, EvaluateFreshnessParams, FreshnessEvaluation,
    FreshnessWindowBounds, FreshnessWindowBoundsParams, MAX_CLOCK_PRODUCT_ENCODING_BYTE_LENGTH,
    MAX_DECLARED_CLOCK_FORMS, MAX_REPRESENTABLE_CLOCK_MILLIS, MAX_RETRY_ATTEMPT_INDEX,
    MAX_RETRY_ATTEMPTS, MAX_RETRY_CEILING_MILLIS, MIN_FRESHNESS_WINDOW_MILLIS,
    MIN_RETRY_DELAY_MILLIS, MIN_WALL_CLOCK_UNIX_MILLIS, RetryBackoffBounds,
    RetryBackoffBoundsParams, RetryBackoffDelayParams,
};
pub use self::interface_error::{
    ClockAuthorityScopeReturn, ClockDeclarationError, ClockDeclarationReturn,
    ClockEncodingVersionReturn, ClockFreshnessVerdictReturn, ClockIdentifierReturn,
    ClockMillisReturn, ClockOperationKindReturn, ClockRequestProductReturn, ClockRequestViewReturn,
    ClockTimestampProductReturn, ClockTimestampViewReturn, FreshnessEvaluationReturn,
    FreshnessWindowBoundsReturn, RetryBackoffBoundsReturn,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock::{
    ClockDeclarationConstructorParamsOverrides, ClockDeclarationOverrides,
    ClockRequestProductOverrides, ClockStagePlanParamsOverrides, ClockTimestampProductOverrides,
    EncodeClockRequestParamsOverrides, EncodeClockTimestampParamsOverrides,
    EvaluateFreshnessParamsOverrides, FreshnessEvaluationOverrides, FreshnessWindowBoundsOverrides,
    FreshnessWindowBoundsParamsOverrides, RetryBackoffBoundsOverrides,
    RetryBackoffBoundsParamsOverrides, RetryBackoffDelayParamsOverrides, build_clock_declaration,
    build_clock_declaration_constructor_params, build_clock_request_product,
    build_clock_stage_plan_params, build_clock_timestamp_product,
    build_encode_clock_request_params, build_encode_clock_timestamp_params,
    build_evaluate_freshness_params, build_freshness_evaluation, build_freshness_window_bounds,
    build_freshness_window_bounds_params, build_retry_backoff_bounds,
    build_retry_backoff_bounds_params, build_retry_backoff_delay_params,
    wrap_raw_clock_request_encoding_for_test, wrap_raw_clock_timestamp_encoding_for_test,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock_generators::{
    generate_valid_clock_request_products, generate_valid_clock_timestamp_products,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock_malformed_generators::{
    generate_malformed_clock_request_products, generate_malformed_clock_timestamp_products,
};

impl ClockIdentifier {
    /// Complete ordered array of all closed [`ClockIdentifier`] variants.
    pub const ALL: [Self; 1] = [Self::OsClock];

    /// Returns the canonical snake-case boundary spelling for this member identifier.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::OsClock => "os_clock",
        }
    }

    /// Admits a canonical member spelling into [`ClockIdentifier`] fail-closed at the configuration boundary.
    pub fn from_name(spelling: &str) -> ClockIdentifierReturn {
        match spelling {
            "os_clock" => Ok(Self::OsClock),
            _ => Err(ClockDeclarationError::UnknownClockIdentifierName),
        }
    }
}

impl ClockOperationKind {
    /// Complete ordered array of all four closed [`ClockOperationKind`] variants in ascending `tag` order (`1_u8..=4_u8`).
    pub const ALL: [Self; 4] = [
        Self::WallClockSample,
        Self::MonotonicSample,
        Self::FreshnessWindowCheck,
        Self::RetryBackoffWait,
    ];

    /// Returns the canonical snake-case spelling for this clock operation kind.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::WallClockSample => "wall_clock_sample",
            Self::MonotonicSample => "monotonic_sample",
            Self::FreshnessWindowCheck => "freshness_window_check",
            Self::RetryBackoffWait => "retry_backoff_wait",
        }
    }

    /// Returns the distinct nonzero `u8` framing tag (`1_u8..=4_u8`) for this clock operation kind.
    #[must_use]
    pub const fn tag(self) -> u8 {
        match self {
            Self::WallClockSample => 1_u8,
            Self::MonotonicSample => 2_u8,
            Self::FreshnessWindowCheck => 3_u8,
            Self::RetryBackoffWait => 4_u8,
        }
    }

    /// Admits a nonzero wire framing tag (`1_u8..=4_u8`) into [`ClockOperationKind`].
    pub const fn from_tag(tag: u8) -> ClockOperationKindReturn {
        match tag {
            1_u8 => Ok(Self::WallClockSample),
            2_u8 => Ok(Self::MonotonicSample),
            3_u8 => Ok(Self::FreshnessWindowCheck),
            4_u8 => Ok(Self::RetryBackoffWait),
            0_u8 | 5_u8..=u8::MAX => {
                Err(ClockDeclarationError::UnknownClockOperationKindTag { tag })
            }
        }
    }

    /// Reports whether this operation is a direct synchronous no-deadline time read (`true`) rather than a deadlined retry wait (`false`).
    #[must_use]
    pub const fn is_read(self) -> bool {
        match self {
            Self::WallClockSample | Self::MonotonicSample | Self::FreshnessWindowCheck => true,
            Self::RetryBackoffWait => false,
        }
    }
}

impl ClockAuthorityScope {
    /// Complete ordered array of all five closed [`ClockAuthorityScope`] variants.
    pub const ALL: [Self; 5] = [
        Self::WallClockReadOnly,
        Self::MonotonicReadOnly,
        Self::WallAndMonotonicReadOnly,
        Self::MonotonicReadAndWait,
        Self::WallAndMonotonicReadAndWait,
    ];

    /// Returns the canonical snake-case spelling for this holder-scoped authority descriptor.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::WallClockReadOnly => "wall_clock_read_only",
            Self::MonotonicReadOnly => "monotonic_read_only",
            Self::WallAndMonotonicReadOnly => "wall_and_monotonic_read_only",
            Self::MonotonicReadAndWait => "monotonic_read_and_wait",
            Self::WallAndMonotonicReadAndWait => "wall_and_monotonic_read_and_wait",
        }
    }

    /// Admits a canonical settings spelling into [`ClockAuthorityScope`] fail-closed.
    pub fn from_name(spelling: &str) -> ClockAuthorityScopeReturn {
        match spelling {
            "wall_clock_read_only" => Ok(Self::WallClockReadOnly),
            "monotonic_read_only" => Ok(Self::MonotonicReadOnly),
            "wall_and_monotonic_read_only" => Ok(Self::WallAndMonotonicReadOnly),
            "monotonic_read_and_wait" => Ok(Self::MonotonicReadAndWait),
            "wall_and_monotonic_read_and_wait" => Ok(Self::WallAndMonotonicReadAndWait),
            _ => Err(ClockDeclarationError::UnknownClockAuthorityScopeName),
        }
    }

    /// Reports whether this granted authority scope permits `operation`.
    #[must_use]
    pub const fn permits_operation(self, operation: ClockOperationKind) -> bool {
        match (self, operation) {
            (Self::WallClockReadOnly, ClockOperationKind::WallClockSample)
            | (Self::MonotonicReadOnly, ClockOperationKind::MonotonicSample)
            | (
                Self::WallAndMonotonicReadOnly,
                ClockOperationKind::WallClockSample
                | ClockOperationKind::MonotonicSample
                | ClockOperationKind::FreshnessWindowCheck,
            )
            | (
                Self::MonotonicReadAndWait,
                ClockOperationKind::MonotonicSample | ClockOperationKind::RetryBackoffWait,
            )
            | (
                Self::WallAndMonotonicReadAndWait,
                ClockOperationKind::WallClockSample
                | ClockOperationKind::MonotonicSample
                | ClockOperationKind::FreshnessWindowCheck
                | ClockOperationKind::RetryBackoffWait,
            ) => true,
            (
                Self::WallClockReadOnly,
                ClockOperationKind::MonotonicSample
                | ClockOperationKind::FreshnessWindowCheck
                | ClockOperationKind::RetryBackoffWait,
            )
            | (
                Self::MonotonicReadOnly,
                ClockOperationKind::WallClockSample
                | ClockOperationKind::FreshnessWindowCheck
                | ClockOperationKind::RetryBackoffWait,
            )
            | (Self::WallAndMonotonicReadOnly, ClockOperationKind::RetryBackoffWait)
            | (
                Self::MonotonicReadAndWait,
                ClockOperationKind::WallClockSample | ClockOperationKind::FreshnessWindowCheck,
            ) => false,
        }
    }

    /// Reports whether every [`ClockOperationKind`] permitted by `requested` is also permitted by `self`.
    #[must_use]
    pub const fn permits_scope(self, requested: Self) -> bool {
        let (Self::WallClockReadOnly
        | Self::MonotonicReadOnly
        | Self::WallAndMonotonicReadOnly
        | Self::MonotonicReadAndWait
        | Self::WallAndMonotonicReadAndWait) = self;
        let (Self::WallClockReadOnly
        | Self::MonotonicReadOnly
        | Self::WallAndMonotonicReadOnly
        | Self::MonotonicReadAndWait
        | Self::WallAndMonotonicReadAndWait) = requested;
        (!requested.permits_operation(ClockOperationKind::WallClockSample)
            || self.permits_operation(ClockOperationKind::WallClockSample))
            && (!requested.permits_operation(ClockOperationKind::MonotonicSample)
                || self.permits_operation(ClockOperationKind::MonotonicSample))
            && (!requested.permits_operation(ClockOperationKind::FreshnessWindowCheck)
                || self.permits_operation(ClockOperationKind::FreshnessWindowCheck))
            && (!requested.permits_operation(ClockOperationKind::RetryBackoffWait)
                || self.permits_operation(ClockOperationKind::RetryBackoffWait))
    }
}

impl ClockEncodingVersion {
    /// Complete ordered array of all closed [`ClockEncodingVersion`] variants in ascending `tag` order (`1_u8`).
    pub const ALL: [Self; 1] = [Self::V1];

    /// Returns the canonical snake-case spelling for this additive encoding version.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::V1 => "v1",
        }
    }

    /// Returns the nonzero `u8` framing tag for this additive encoding version.
    #[must_use]
    pub const fn tag(self) -> u8 {
        match self {
            Self::V1 => 1_u8,
        }
    }

    /// Admits a retained wire version tag into [`ClockEncodingVersion`], refusing unrecognized tags fail-closed.
    pub const fn from_tag(tag: u8) -> ClockEncodingVersionReturn {
        match tag {
            1_u8 => Ok(Self::V1),
            0_u8 | 2_u8..=u8::MAX => {
                Err(ClockDeclarationError::UnsupportedEncodingVersion { version_tag: tag })
            }
        }
    }
}

impl ClockFreshnessVerdict {
    /// Complete ordered array of all three closed [`ClockFreshnessVerdict`] variants in ascending `tag` order (`1_u8..=3_u8`).
    pub const ALL: [Self; 3] = [
        Self::FreshWithinWindow,
        Self::StalePastWindow,
        Self::ClockRegressionDetected,
    ];

    /// Returns the canonical snake-case spelling for this `XA-06` freshness classification.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::FreshWithinWindow => "fresh_within_window",
            Self::StalePastWindow => "stale_past_window",
            Self::ClockRegressionDetected => "clock_regression_detected",
        }
    }

    /// Returns the distinct nonzero `u8` framing tag (`1_u8..=3_u8`) for this freshness classification.
    #[must_use]
    pub const fn tag(self) -> u8 {
        match self {
            Self::FreshWithinWindow => 1_u8,
            Self::StalePastWindow => 2_u8,
            Self::ClockRegressionDetected => 3_u8,
        }
    }

    /// Admits a nonzero wire framing tag (`1_u8..=3_u8`) into [`ClockFreshnessVerdict`].
    pub const fn from_tag(tag: u8) -> ClockFreshnessVerdictReturn {
        match tag {
            1_u8 => Ok(Self::FreshWithinWindow),
            2_u8 => Ok(Self::StalePastWindow),
            3_u8 => Ok(Self::ClockRegressionDetected),
            0_u8 | 4_u8..=u8::MAX => {
                Err(ClockDeclarationError::UnknownClockFreshnessVerdictTag { tag })
            }
        }
    }
}
