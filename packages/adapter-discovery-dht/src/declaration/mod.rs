//! Static `DiscoveryDeclaration` for `DiscoveryIdentifier::Dht` (`ReadOnlyNonIrreversible`, `SafeIdempotentRetry`, `DiscoveryInnerServiceExpectation::None`) over [`crate::settings`], [`boundary_wrappers::idempotency_primitives`], [`protocol_products::deployment_identity`], [`protocol_products::merkle_commitment`], [`protocol_products::swarm_locators`], and [`discovery_port::declaration`].
//!
//! This declaration folder binds admitted mainline DHT discovery settings from [`crate::settings`] to `DiscoveryDeclaration` from [`discovery_port::declaration`] for `DiscoveryIdentifier::Dht`, declares zero inner family dependencies (`DiscoveryInnerServiceExpectation::None`) and zero shared transport engine or sibling adapter handle for pre-fold declaration-graph cycle checks and composition-root wiring, enforces monotonic least-authority narrowing across `DhtUdpBindScope`, per-query candidate ceilings, query fan-out, lookup concurrency, UDP datagram ceilings, call deadlines, and retry-backoff bounds, and verifies stage `DiscoveryStagePlanParams` against admitted query forms, output codecs, and candidate ceilings with zero network, socket, or clock side effects.
//!
//! Requirements:
//! - `SW-02@v2`
//!
//! Architectural surface and owned types (zero shared word prefix or suffix across any closed enum's variants, zero production `Default` implementations, and zero socket, runtime, or transport-engine types on the public surface):
//! - Declared capability and intake-ceiling constants aligning directly with [`discovery_port::declaration`] so pre-fold checks compare exact integers with zero lossy casts:
//!   - `DHT_DISCOVERY_ACCEPTED_QUERY_FORMS_COUNT` (`24_usize`, equal to `DiscoveryLocatorQueryForm::ALL.len()`, covering all 24 `BitTorrentV1` and `MerkleStreamNative` root-only, deployment-ciphertext, and deployment-sidecar query forms parameterized over [`protocol_products::deployment_identity`], [`protocol_products::merkle_commitment`], and [`protocol_products::swarm_locators`]).
//!   - `DHT_DISCOVERY_SUPPORTED_OUTPUT_CODECS_COUNT` (`2_usize`, equal to `SwarmCodecKind::ALL.len()`, admitting both `FieldFrame` and `EvmAbi` canonical encodings from [`protocol_products::swarm_locators`]).
//!   - `DHT_DISCOVERY_MAX_CANDIDATES_PER_QUERY_CEILING` (`256_usize`, equal to `MAX_CANDIDATES_PER_SOURCE_LIMIT` in [`discovery_port::declaration`], matching the family per-source candidate ceiling).
//! - Closed-set identifiers (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, derived total order matching `ALL`, total lowercase snake-case `const fn name(self) -> &'static str`, boundary `try_from_name(name: &str) -> <Identifier>AdmissionReturn`, and `TryFrom<&str>`):
//!   - `DhtDiscoveryDeclarationDomain` (`DhtDiscoveryDeclarationDomainAdmissionReturn`; `ALL: [Self; 2]`; `Domain` (`"domain"`), `ScopeKind` (`"scope_kind"`)), typing unknown-name boundary refusals without carrying closed-set domain names as raw text.
//!   - `DhtDiscoveryDeclarationScopeKind` (`DhtDiscoveryDeclarationScopeKindAdmissionReturn`; `ALL: [Self; 2]`; `StaticFullCapability` (`"static_full_capability"`), `SettingsScoped` (`"settings_scoped"`)), distinguishing unnarrowed static catalog capability ceilings from settings-narrowed least-authority adapter declarations.
//! - Adapter member declaration and monotonic authority-narrowing value object over [`discovery_port::declaration`] and [`crate::settings`]:
//!   - `DhtDiscoveryDeclaration` (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`):
//!     - Keeps all fields private (`scope_kind: DhtDiscoveryDeclarationScopeKind`, `member_declaration: DiscoveryDeclaration`, `udp_bind_scope: DhtUdpBindScope`, `query_fan_out: u8`, `max_concurrent_lookups: u8`, `max_udp_datagram_bytes: u16`, `call_deadline_millis: u64`, `retry_initial_backoff_millis: u64`, `retry_backoff_ceiling_millis: u64`, `max_retry_attempts: u8`) so valid instances exist strictly as outputs of `try_new`, `declare_dht_discovery`, or `narrow_for_settings` (correctness by construction).
//!     - Fixes `member_declaration` invariants for `DiscoveryIdentifier::Dht`: `identifier() == DiscoveryIdentifier::Dht`, `accepted_query_forms() == &BTreeSet::from(DiscoveryLocatorQueryForm::ALL)` (all 24 closed locator query forms), `emission_policy() == CandidatePeerPolicy::ObservedUnfiltered`, `supported_output_codecs() == &BTreeSet::from(SwarmCodecKind::ALL)` (`FieldFrame` and `EvmAbi`), `inner_service_expectation() == &DiscoveryInnerServiceExpectation::None`, `effect_posture() == DiscoveryEffectPosture::ReadOnlyNonIrreversible`, `crash_repetition() == DiscoveryCrashRepetition::SafeIdempotentRetry` (safe bounded retry under `StageIdempotencyKey` from [`boundary_wrappers::idempotency_primitives`]), and `can_raise_post_admission_failure() == true`.
//!     - Rationale for `emission_policy == CandidatePeerPolicy::ObservedUnfiltered`: mainline DHT KRPC `get_peers` responses arrive from untrusted remote peers over UDP; emitting `ObservedUnfiltered` lets `discovery-port` apply stage-configured bogon and reachability admission (`LocalNetwork` or `GlobalUnicast`) centrally without aborting member batch decodes, making the DHT adapter structurally compatible with both stage peer-admission policies.
//!     - Rationale for `DiscoveryInnerServiceExpectation::None` and zero inner family set: mainline DHT peer discovery depends solely on local non-blocking UDP sockets and `clock-port` at runtime, invoking zero inner `chain-port` or `transport-port` calls and keeping peer discovery strictly decoupled from `adapter-transport-rqbit` and sibling adapters.
//!     - Rationale for binding ordered resource ceilings while keeping `bootstrap_nodes` and `udp_bind_port` out of `DhtDiscoveryDeclaration`: `udp_bind_scope`, `max_candidates_per_query`, `query_fan_out`, `max_concurrent_lookups`, `max_udp_datagram_bytes`, `call_deadline_millis`, `retry_initial_backoff_millis`, `retry_backoff_ceiling_millis`, and `max_retry_attempts` form a totally ordered least-authority capability envelope checkable pre-fold, whereas bootstrap endpoints and local UDP bind port are runtime adapter wiring parameters supplied strictly to post-fold construction.
//!     - `StaticFullCapability` binds `max_candidates_per_query: MAX_CANDIDATES_PER_SOURCE_LIMIT` (`256`), `udp_bind_scope: DhtUdpBindScope::DualStackUnspecified`, `query_fan_out: MAX_QUERY_FAN_OUT` (`16`), `max_concurrent_lookups: MAX_MAX_CONCURRENT_LOOKUPS` (`32`), `max_udp_datagram_bytes: MAX_UDP_DATAGRAM_BYTES` (`4_096`), `call_deadline_millis: MAX_CALL_DEADLINE_MILLIS` (`60_000`), `retry_initial_backoff_millis: MAX_RETRY_INITIAL_BACKOFF_MILLIS` (`10_000`), `retry_backoff_ceiling_millis: MAX_RETRY_BACKOFF_CEILING_MILLIS` (`60_000`), and `max_retry_attempts: MAX_MAX_RETRY_ATTEMPTS` (`8`).
//!     - `SettingsScoped` binds `max_candidates_per_query: settings.max_candidates_per_query().get()`, `udp_bind_scope: settings.udp_bind_scope()`, `query_fan_out: settings.query_fan_out()`, `max_concurrent_lookups: settings.max_concurrent_lookups()`, `max_udp_datagram_bytes: settings.max_udp_datagram_bytes()`, `call_deadline_millis: settings.call_deadline_millis()`, `retry_initial_backoff_millis: settings.retry_initial_backoff_millis()`, `retry_backoff_ceiling_millis: settings.retry_backoff_ceiling_millis()`, and `max_retry_attempts: settings.max_retry_attempts()` from [`crate::settings`].
//!     - Constructed at boundaries via `DhtDiscoveryDeclaration::try_new(params: DhtDiscoveryDeclarationConstructorParams) -> DhtDiscoveryDeclarationReturn` (`Result<DhtDiscoveryDeclaration, DhtDiscoveryDeclarationError>`) or through `declare_dht_discovery` and `narrow_for_settings`.
//!     - Exposes read-only accessors (`scope_kind`, `member_id` returning `DiscoveryIdentifier::Dht`, `member_declaration`, `udp_bind_scope`, `query_fan_out`, `max_concurrent_lookups`, `max_udp_datagram_bytes`, `call_deadline_millis`, `retry_initial_backoff_millis`, `retry_backoff_ceiling_millis`, `max_retry_attempts`, and `accepts_query_form(&self, query_form: DiscoveryLocatorQueryForm) -> bool`), monotonic narrowing `narrow_for_settings(&self, settings: &DhtDiscoverySettings) -> DhtDiscoveryDeclarationReturn`, and pre-fold stage plan admission `admits_plan_params(&self, plan_params: &DiscoveryStagePlanParams) -> DhtDiscoveryPlanAdmissionReturn` (`Result<(), DhtDiscoveryDeclarationError>`).
//! - Distinct pre-fold declaration refusal `DhtDiscoveryDeclarationError` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`, `From<DiscoveryDeclarationError>`, uniquely owned with zero `Arc`/`Rc`, zero raw secret bytes, and zero socket or runtime handles; separate from `DiscoveryError`, `DhtDiscoverySettingsRefusal`, and `DhtDiscoveryError`):
//!   - `std::error::Error::source` returns `Some(inner)` strictly on `DiscoveryDeclaration(inner)` (surfacing `DiscoveryDeclarationError` unchanged without alteration) and `None` on all other variants.
//!   - Upstream, identifier, and member-invariant variants: `DiscoveryDeclaration(DiscoveryDeclarationError)`, `UnknownIdentifierName { domain: DhtDiscoveryDeclarationDomain, unrecognized_name: String }`, `UnexpectedMemberIdentifier { actual_identifier: DiscoveryIdentifier }`, `MissingAcceptedQueryForm { missing_form: DiscoveryLocatorQueryForm }`, `UnexpectedEmissionPolicy { actual_policy: CandidatePeerPolicy }`, `MissingSupportedOutputCodec { missing_codec: SwarmCodecKind }`, `UnexpectedInnerServiceExpectation`, and `InvalidEffectOrFailurePosture`.
//!   - Operational bound and scope-consistency variants: `QueryFanOutOutOfBounds { actual_fan_out: u8, min_fan_out: u8, max_fan_out: u8 }`, `MaxConcurrentLookupsOutOfBounds { actual_lookups: u8, min_lookups: u8, max_lookups: u8 }`, `MaxUdpDatagramBytesOutOfBounds { actual_bytes: u16, min_bytes: u16, max_bytes: u16 }`, `CallDeadlineOutOfBounds { actual_millis: u64, min_millis: u64, max_millis: u64 }`, `RetryInitialBackoffOutOfBounds { actual_millis: u64, min_millis: u64, max_millis: u64 }`, `RetryBackoffCeilingOutOfBounds { actual_millis: u64, min_millis: u64, max_millis: u64 }`, `BackoffCeilingBelowInitialDelay { initial_millis: u64, ceiling_millis: u64 }`, `MaxRetryAttemptsOutOfBounds { actual_attempts: u8, min_attempts: u8, max_attempts: u8 }`, and `ScopeBoundsMismatch { scope_kind: DhtDiscoveryDeclarationScopeKind }`.
//!   - Monotonic narrowing variants: `UdpBindScopeWideningRefused { parent_scope: DhtUdpBindScope, requested_scope: DhtUdpBindScope }`, `CandidateLimitWideningRefused { parent_limit: usize, requested_limit: usize }`, `QueryFanOutWideningRefused { parent_fan_out: u8, requested_fan_out: u8 }`, `MaxConcurrentLookupsWideningRefused { parent_lookups: u8, requested_lookups: u8 }`, `MaxUdpDatagramBytesWideningRefused { parent_bytes: u16, requested_bytes: u16 }`, `CallDeadlineWideningRefused { parent_deadline_millis: u64, requested_deadline_millis: u64 }`, `RetryInitialBackoffWideningRefused { parent_millis: u64, requested_millis: u64 }`, `RetryBackoffCeilingWideningRefused { parent_millis: u64, requested_millis: u64 }`, and `MaxRetryAttemptsWideningRefused { parent_attempts: u8, requested_attempts: u8 }`.
//!   - Stage plan admission variants: `PlanExcludesDhtSource`, `PlanOutputCodecUnaccepted { output_codec_kind: SwarmCodecKind }`, and `PlanCandidatesPerSourceExceedsDeclaration { requested_limit: usize, declared_limit: usize }`.
//! - Primary standalone four-slot function and signature aliases:
//!   - `DeclareDhtDiscoveryDeps {}` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, fieldless because pre-fold declaration construction invokes zero external ports).
//!   - `DeclareDhtDiscoveryParams {}` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, fieldless because the declaration scope and optional admitted settings travel inside the closed payload sum so illegal scope-settings pairs are unrepresentable).
//!   - Closed payload sum `DeclareDhtDiscoveryPayload` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Hash`): `StaticFullCapability` and `SettingsScoped(DhtDiscoverySettings)`.
//!   - `DeclareDhtDiscoverySuccessReturn { pub declaration: DhtDiscoveryDeclaration }` (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`).
//!   - `DeclareDhtDiscoveryReturn = Result<DeclareDhtDiscoverySuccessReturn, DhtDiscoveryDeclarationError>`.
//!   - `DeclareDhtDiscoveryFn = fn(&DeclareDhtDiscoveryDeps, DeclareDhtDiscoveryParams, DeclareDhtDiscoveryPayload) -> DeclareDhtDiscoveryReturn`.
//!   - `declare_dht_discovery(deps: &DeclareDhtDiscoveryDeps, params: DeclareDhtDiscoveryParams, payload: DeclareDhtDiscoveryPayload) -> DeclareDhtDiscoveryReturn`.
//! - Behind `#[cfg(any(test, feature = "test-support"))]`:
//!   - Standard `<Type>Overrides` (`Default`) and `build_<type>` builders for `DeclareDhtDiscoveryDeps`, `DeclareDhtDiscoveryParams`, `DhtDiscoveryDeclarationConstructorParams`, `DhtDiscoveryDeclaration`, and `DeclareDhtDiscoverySuccessReturn`, plus `mock_declare_dht_discovery` matching `DeclareDhtDiscoveryFn`.
//!   - Deterministic seeded `proptest` strategy `arb_dht_discovery_declaration` generating both `StaticFullCapability` and `SettingsScoped` declarations across all three `DhtUdpBindScope` variants and valid candidate-limit, query fan-out, lookup-concurrency, UDP datagram, deadline, and backoff bounds.
//!
//! Branches (`name`, `try_from_name`, and `TryFrom<&str>` across `DhtDiscoveryDeclarationDomain` and `DhtDiscoveryDeclarationScopeKind`):
//! - `BRANCH-IDENTIFIER-SPELLING`: Condition: any closed variant of `DhtDiscoveryDeclarationDomain` or `DhtDiscoveryDeclarationScopeKind` is queried via `name(self)`.
//!   Decision: exhaustive `match` with zero wildcard arms maps each closed variant to its distinct canonical lowercase snake-case `&'static str` spelling. Dependency: none.
//!   Outcome: returns the variant's distinct static spelling.
//! - `BRANCH-IDENTIFIER-ADMIT-KNOWN-NAME`: Condition: boundary `name` matches one variant spelling in the target identifier's `ALL` slice (`TryFrom<&str>` delegates to `try_from_name`).
//!   Decision: total spelling scan across `ALL` locates the unique closed variant owning `name`. Dependency: `<Identifier>::name`.
//!   Outcome: returns `Ok(variant)`.
//! - `BRANCH-IDENTIFIER-REFUSE-UNKNOWN-NAME`: Condition: boundary `name` matches no spelling in the target identifier's `ALL` slice.
//!   Decision: spelling scan exhausts `ALL` without match and fails closed at the text boundary. Dependency: `<Identifier>::name`.
//!   Outcome: returns `Err(DhtDiscoveryDeclarationError::UnknownIdentifierName { domain, unrecognized_name: name.to_owned() })`.
//!
//! Branches (canonical closed-set and ordered-record ordering across `DhtDiscoveryDeclarationDomain`, `DhtDiscoveryDeclarationScopeKind`, `DhtDiscoveryDeclaration`, and `DeclareDhtDiscoverySuccessReturn`):
//! - `BRANCH-CLOSED-SET-ORDER`: Condition: closed-set identifiers (`ALL` slices), `DhtDiscoveryDeclaration`, or `DeclareDhtDiscoverySuccessReturn` values are compared via `PartialOrd`/`Ord` or collected into `BTreeSet`.
//!   Decision: derived `Ord` (with zero hand-written `Ord` implementations) orders every unit closed-set enum strictly in declaration order matching its `ALL` slice and orders structs lexicographically by declared fields. Dependency: `Ord::cmp`.
//!   Outcome: returns deterministic `std::cmp::Ordering` with every `ALL` slice strictly ascending.
//!
//! Branches (`DhtDiscoveryDeclaration::try_new`, accessors, `narrow_for_settings`, and `admits_plan_params`):
//! - `BRANCH-DECLARATION-TRY-NEW-MEMBER-OR-FORMS-INVALID`: Condition: `params.member_declaration.identifier() != DiscoveryIdentifier::Dht`, `accepted_query_forms()` omits any variant of `DiscoveryLocatorQueryForm::ALL`, `emission_policy() != CandidatePeerPolicy::ObservedUnfiltered`, or `supported_output_codecs()` omits any variant of `SwarmCodecKind::ALL`.
//!   Decision: enforces `DiscoveryIdentifier::Dht` identity, full 24-form query acceptance, `ObservedUnfiltered` member emission, and dual `FieldFrame`/`EvmAbi` codec support (`SW-02@v2`). Dependency: `DiscoveryDeclaration::{identifier, accepted_query_forms, emission_policy, supported_output_codecs}` from [`discovery_port::declaration`].
//!   Outcome: returns `Err(DhtDiscoveryDeclarationError::UnexpectedMemberIdentifier { actual_identifier })`, `Err(DhtDiscoveryDeclarationError::MissingAcceptedQueryForm { missing_form })`, `Err(DhtDiscoveryDeclarationError::UnexpectedEmissionPolicy { actual_policy })`, or `Err(DhtDiscoveryDeclarationError::MissingSupportedOutputCodec { missing_codec })`.
//! - `BRANCH-DECLARATION-TRY-NEW-INNER-OR-POSTURE-INVALID`: Condition: `inner_service_expectation() != &DiscoveryInnerServiceExpectation::None`, `effect_posture() != DiscoveryEffectPosture::ReadOnlyNonIrreversible`, `crash_repetition() != DiscoveryCrashRepetition::SafeIdempotentRetry`, or `!can_raise_post_admission_failure()`.
//!   Decision: enforces zero inner family expectations, read-only non-irreversible posture, safe idempotent retry under `StageIdempotencyKey` from [`boundary_wrappers::idempotency_primitives`], and declared post-admission failure capability (`SW-02@v2`). Dependency: `DiscoveryDeclaration::{inner_service_expectation, effect_posture, crash_repetition, can_raise_post_admission_failure}` from [`discovery_port::declaration`].
//!   Outcome: returns `Err(DhtDiscoveryDeclarationError::UnexpectedInnerServiceExpectation)` or `Err(DhtDiscoveryDeclarationError::InvalidEffectOrFailurePosture)`.
//! - `BRANCH-DECLARATION-TRY-NEW-BOUNDS-OR-SCOPE-MISMATCH`: Condition: `params.query_fan_out` lies outside `MIN_QUERY_FAN_OUT..=MAX_QUERY_FAN_OUT`, `params.max_concurrent_lookups` lies outside `MIN_MAX_CONCURRENT_LOOKUPS..=MAX_MAX_CONCURRENT_LOOKUPS`, `params.max_udp_datagram_bytes` lies outside `MIN_UDP_DATAGRAM_BYTES..=MAX_UDP_DATAGRAM_BYTES`, `params.call_deadline_millis` lies outside `MIN_CALL_DEADLINE_MILLIS..=MAX_CALL_DEADLINE_MILLIS`, `params.retry_initial_backoff_millis` lies outside `MIN_RETRY_INITIAL_BACKOFF_MILLIS..=MAX_RETRY_INITIAL_BACKOFF_MILLIS`, `params.retry_backoff_ceiling_millis` lies outside `MIN_RETRY_BACKOFF_CEILING_MILLIS..=MAX_RETRY_BACKOFF_CEILING_MILLIS`, `params.retry_backoff_ceiling_millis < params.retry_initial_backoff_millis`, `params.max_retry_attempts` lies outside `MIN_MAX_RETRY_ATTEMPTS..=MAX_MAX_RETRY_ATTEMPTS`, or `StaticFullCapability` carries non-ceiling bounds or non-`DualStackUnspecified` `udp_bind_scope`.
//!   Decision: enforces operational fan-out, concurrency, UDP datagram, deadline, monotonic backoff-window, and retry-count bounds from [`crate::settings`] and exact ceiling agreement on `StaticFullCapability`. Dependency: `DiscoveryDeclaration::max_candidates_per_query` from [`discovery_port::declaration`], bound constants from [`crate::settings`].
//!   Outcome: returns `Err(DhtDiscoveryDeclarationError::{QueryFanOutOutOfBounds, MaxConcurrentLookupsOutOfBounds, MaxUdpDatagramBytesOutOfBounds, CallDeadlineOutOfBounds, RetryInitialBackoffOutOfBounds, RetryBackoffCeilingOutOfBounds, BackoffCeilingBelowInitialDelay, MaxRetryAttemptsOutOfBounds, ScopeBoundsMismatch})` with the exact offending field payload.
//! - `BRANCH-DECLARATION-TRY-NEW-VALID-AND-ACCESSORS`: Condition: `params` satisfies all member identity, accepted query-form, `ObservedUnfiltered` emission, dual codec, zero inner-service, read-only retry posture, operational bound, and scope-consistency invariants.
//!   Decision: constructs immutable `DhtDiscoveryDeclaration` and exposes every read-only accessor (`scope_kind`, `member_id`, `member_declaration`, `udp_bind_scope`, `query_fan_out`, `max_concurrent_lookups`, `max_udp_datagram_bytes`, `call_deadline_millis`, `retry_initial_backoff_millis`, `retry_backoff_ceiling_millis`, `max_retry_attempts`, and `accepts_query_form`). Dependency: `DiscoveryDeclaration::accepts_query_form` from [`discovery_port::declaration`].
//!   Outcome: returns `Ok(DhtDiscoveryDeclaration)` (and each accessor returns its stored value or `member_declaration.accepts_query_form(query_form)`).
//! - `BRANCH-NARROW-FOR-SETTINGS-WIDENING-REFUSED`: Condition: `settings.udp_bind_scope() > self.udp_bind_scope`, `settings.max_candidates_per_query().get() > self.member_declaration.max_candidates_per_query()`, `settings.query_fan_out() > self.query_fan_out`, `settings.max_concurrent_lookups() > self.max_concurrent_lookups`, `settings.max_udp_datagram_bytes() > self.max_udp_datagram_bytes`, `settings.call_deadline_millis() > self.call_deadline_millis`, `settings.retry_initial_backoff_millis() > self.retry_initial_backoff_millis`, `settings.retry_backoff_ceiling_millis() > self.retry_backoff_ceiling_millis`, or `settings.max_retry_attempts() > self.max_retry_attempts`.
//!   Decision: enforces monotonic least-authority narrowing across UDP bind scope (`LoopbackOnly < Ipv4Unspecified < DualStackUnspecified`), candidate ceiling, query fan-out, lookup concurrency, UDP datagram ceiling, call deadline, retry backoff delays, and retry attempt ceiling. Dependency: `DhtDiscoverySettings` accessors from [`crate::settings`], `DiscoveryDeclaration::max_candidates_per_query` from [`discovery_port::declaration`].
//!   Outcome: returns `Err(DhtDiscoveryDeclarationError::{UdpBindScopeWideningRefused, CandidateLimitWideningRefused, QueryFanOutWideningRefused, MaxConcurrentLookupsWideningRefused, MaxUdpDatagramBytesWideningRefused, CallDeadlineWideningRefused, RetryInitialBackoffWideningRefused, RetryBackoffCeilingWideningRefused, MaxRetryAttemptsWideningRefused})` with the exact parent and requested bounds.
//! - `BRANCH-NARROW-FOR-SETTINGS-VALID`: Condition: every operational bound and `udp_bind_scope` in `settings` is monotonically within `self`.
//!   Decision: constructs the narrowed `DiscoveryDeclaration` via `DiscoveryDeclaration::try_new` (propagating `DiscoveryDeclarationError` unchanged if refused) with `settings.max_candidates_per_query().get()`, and returns the `SettingsScoped` `DhtDiscoveryDeclaration` (`SW-02@v2`). Dependency: `DiscoveryDeclaration::try_new` from [`discovery_port::declaration`], `DhtDiscoverySettings` accessors from [`crate::settings`].
//!   Outcome: returns `Ok(DhtDiscoveryDeclaration)` with `scope_kind() == DhtDiscoveryDeclarationScopeKind::SettingsScoped`.
//! - `BRANCH-ADMITS-PLAN-PARAMS-REFUSED`: Condition: `!plan_params.includes_source(DiscoveryIdentifier::Dht)`, `!self.member_declaration.supports_output_codec(plan_params.output_codec_kind())`, or `plan_params.max_candidates_per_source() > self.member_declaration.max_candidates_per_query()`.
//!   Decision: checks configured source inclusion, supported output codec, and per-source candidate ceiling against `self.member_declaration` (`SW-02@v2`). Dependency: `DiscoveryStagePlanParams::{includes_source, output_codec_kind, max_candidates_per_source}` and `DiscoveryDeclaration::{supports_output_codec, max_candidates_per_query}` from [`discovery_port::declaration`].
//!   Outcome: returns `Err(DhtDiscoveryDeclarationError::PlanExcludesDhtSource)`, `Err(DhtDiscoveryDeclarationError::PlanOutputCodecUnaccepted { output_codec_kind })`, or `Err(DhtDiscoveryDeclarationError::PlanCandidatesPerSourceExceedsDeclaration { requested_limit, declared_limit })`.
//! - `BRANCH-ADMITS-PLAN-PARAMS-VALID`: Condition: `plan_params` includes `DiscoveryIdentifier::Dht`, selects a supported output codec, and requests `max_candidates_per_source() <= self.member_declaration.max_candidates_per_query()`.
//!   Decision: confirms the stage plan falls strictly inside this declaration's admitted capability surface (admitting both `DiscoveryAdmittedPeerPolicy::LocalNetwork` and `DiscoveryAdmittedPeerPolicy::GlobalUnicast` because member emission is `ObservedUnfiltered` and `discovery-port` applies stage peer filtering centrally). Dependency: `DiscoveryStagePlanParams` and `DiscoveryDeclaration` accessors from [`discovery_port::declaration`].
//!   Outcome: returns `Ok(())`.
//!
//! Branches (`declare_dht_discovery`):
//! - `BRANCH-DECLARE-STATIC-FULL-CAPABILITY`: Condition: `payload` is `DeclareDhtDiscoveryPayload::StaticFullCapability`.
//!   Decision: constructs the unnarrowed `DiscoveryDeclaration` for `DiscoveryIdentifier::Dht` across all 24 `DiscoveryLocatorQueryForm::ALL` query forms, `CandidatePeerPolicy::ObservedUnfiltered`, both `SwarmCodecKind::ALL` codecs, `MAX_CANDIDATES_PER_SOURCE_LIMIT` (`256`), `DiscoveryInnerServiceExpectation::None`, `DiscoveryEffectPosture::ReadOnlyNonIrreversible`, `DiscoveryCrashRepetition::SafeIdempotentRetry`, and `can_raise_post_admission_failure: true` via `DiscoveryDeclaration::try_new`, binding `DhtUdpBindScope::DualStackUnspecified` and all operational ceiling constants from [`crate::settings`] (`SW-02@v2`). Dependency: `DiscoveryDeclaration::try_new` from [`discovery_port::declaration`].
//!   Outcome: returns `Ok(DeclareDhtDiscoverySuccessReturn { declaration })` with `declaration.scope_kind() == DhtDiscoveryDeclarationScopeKind::StaticFullCapability` (or propagates `Err(DhtDiscoveryDeclarationError::DiscoveryDeclaration(source))` unchanged).
//! - `BRANCH-DECLARE-SETTINGS-SCOPED-VALID`: Condition: `payload` is `DeclareDhtDiscoveryPayload::SettingsScoped(settings)`.
//!   Decision: constructs the static full-capability declaration and monotonically narrows it via `narrow_for_settings(&settings)` to the admitted `udp_bind_scope`, `max_candidates_per_query`, `query_fan_out`, `max_concurrent_lookups`, `max_udp_datagram_bytes`, `call_deadline_millis`, `retry_initial_backoff_millis`, `retry_backoff_ceiling_millis`, and `max_retry_attempts` (`SW-02@v2`). Dependency: `DiscoveryDeclaration::try_new` from [`discovery_port::declaration`], `DhtDiscoveryDeclaration::narrow_for_settings`, `DhtDiscoverySettings` accessors from [`crate::settings`].
//!   Outcome: returns `Ok(DeclareDhtDiscoverySuccessReturn { declaration })` with `declaration.scope_kind() == DhtDiscoveryDeclarationScopeKind::SettingsScoped` (or propagates `Err(DhtDiscoveryDeclarationError::DiscoveryDeclaration(source))` unchanged).

mod error_fmt;
mod impls;
mod interface;
#[cfg(any(test, feature = "test-support"))]
mod mock;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_declaration;
#[cfg(test)]
mod test_narrowing;

use crate::settings::{
    DhtUdpBindScope, MAX_CALL_DEADLINE_MILLIS, MAX_MAX_CONCURRENT_LOOKUPS, MAX_MAX_RETRY_ATTEMPTS,
    MAX_QUERY_FAN_OUT, MAX_RETRY_BACKOFF_CEILING_MILLIS, MAX_RETRY_INITIAL_BACKOFF_MILLIS,
    MAX_UDP_DATAGRAM_BYTES,
};

pub use self::interface::{
    DHT_DISCOVERY_ACCEPTED_QUERY_FORMS_COUNT, DHT_DISCOVERY_MAX_CANDIDATES_PER_QUERY_CEILING,
    DHT_DISCOVERY_SUPPORTED_OUTPUT_CODECS_COUNT, DeclareDhtDiscoveryDeps, DeclareDhtDiscoveryFn,
    DeclareDhtDiscoveryParams, DeclareDhtDiscoveryPayload, DeclareDhtDiscoveryReturn,
    DeclareDhtDiscoverySuccessReturn, DhtDiscoveryDeclaration,
    DhtDiscoveryDeclarationConstructorParams, DhtDiscoveryDeclarationDomain,
    DhtDiscoveryDeclarationDomainAdmissionReturn, DhtDiscoveryDeclarationError,
    DhtDiscoveryDeclarationReturn, DhtDiscoveryDeclarationScopeKind,
    DhtDiscoveryDeclarationScopeKindAdmissionReturn, DhtDiscoveryPlanAdmissionReturn,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock::{
    DeclareDhtDiscoveryDepsOverrides, DeclareDhtDiscoveryParamsOverrides,
    DeclareDhtDiscoverySuccessReturnOverrides, DhtDiscoveryDeclarationConstructorParamsOverrides,
    DhtDiscoveryDeclarationOverrides, arb_dht_discovery_declaration,
    build_declare_dht_discovery_deps, build_declare_dht_discovery_params,
    build_declare_dht_discovery_success_return, build_dht_discovery_declaration,
    build_dht_discovery_declaration_constructor_params, mock_declare_dht_discovery,
};

fn build_static_full_capability_declaration() -> DhtDiscoveryDeclarationReturn {
    let member_declaration =
        self::impls::build_dht_member_declaration(DHT_DISCOVERY_MAX_CANDIDATES_PER_QUERY_CEILING)?;
    DhtDiscoveryDeclaration::try_new(DhtDiscoveryDeclarationConstructorParams {
        scope_kind: DhtDiscoveryDeclarationScopeKind::StaticFullCapability,
        member_declaration,
        udp_bind_scope: DhtUdpBindScope::DualStackUnspecified,
        query_fan_out: MAX_QUERY_FAN_OUT,
        max_concurrent_lookups: MAX_MAX_CONCURRENT_LOOKUPS,
        max_udp_datagram_bytes: MAX_UDP_DATAGRAM_BYTES,
        call_deadline_millis: MAX_CALL_DEADLINE_MILLIS,
        retry_initial_backoff_millis: MAX_RETRY_INITIAL_BACKOFF_MILLIS,
        retry_backoff_ceiling_millis: MAX_RETRY_BACKOFF_CEILING_MILLIS,
        max_retry_attempts: MAX_MAX_RETRY_ATTEMPTS,
    })
}

/// Constructs a static full-capability or settings-narrowed [`DhtDiscoveryDeclaration`] for
/// `DiscoveryIdentifier::Dht` with zero inner family dependencies and zero network, socket, or clock I/O.
///
/// # Examples
///
/// ```
/// // Covers: SW-02@v2, BRANCH-DECLARE-STATIC-FULL-CAPABILITY, BRANCH-DECLARE-SETTINGS-SCOPED-VALID, BRANCH-ADMITS-PLAN-PARAMS-VALID, BRANCH-ADMITS-PLAN-PARAMS-REFUSED
/// // Contract: declare_dht_discovery constructs StaticFullCapability and SettingsScoped declarations and enforces per-source candidate ceilings and source inclusion on stage plans.
/// // Arrange: fieldless deps/params, admitted settings capped at 32 candidates with loopback_only bind scope, a valid Dht stage plan at 32 candidates, and an over-limit stage plan at 64 candidates.
/// // Act: invoke declare_dht_discovery for static and settings-scoped payloads, then check admits_plan_params on the settings-scoped declaration.
/// // Assert: static declaration exposes all 24 query forms and 256-candidate ceiling, settings-scoped declaration narrows to 32 candidates, admits the 32-candidate plan, and refuses the 64-candidate plan with PlanCandidatesPerSourceExceedsDeclaration.
/// use std::collections::BTreeSet;
/// use adapter_discovery_dht::declaration::{
///     DHT_DISCOVERY_ACCEPTED_QUERY_FORMS_COUNT, DHT_DISCOVERY_MAX_CANDIDATES_PER_QUERY_CEILING,
///     DeclareDhtDiscoveryDeps, DeclareDhtDiscoveryParams, DeclareDhtDiscoveryPayload,
///     DhtDiscoveryDeclarationError, DhtDiscoveryDeclarationScopeKind, declare_dht_discovery,
/// };
/// use adapter_discovery_dht::settings::{
///     AdmitDhtDiscoverySettingsDeps, AdmitDhtDiscoverySettingsParams, DhtUdpBindScope,
///     admit_dht_discovery_settings,
/// };
/// use discovery_port::declaration::{
///     DiscoveryAdmittedPeerPolicy, DiscoveryIdentifier, DiscoveryStagePlanParams,
///     DiscoveryStagePlanParamsConstructorParams,
/// };
/// use protocol_products::deployment_identity::SettlementTierIdentifier;
/// use protocol_products::swarm_locators::SwarmCodecKind;
///
/// // Arrange
/// let deps = DeclareDhtDiscoveryDeps {};
/// let params = DeclareDhtDiscoveryParams {};
/// let settings_deps = AdmitDhtDiscoverySettingsDeps {};
/// let settings_params = AdmitDhtDiscoverySettingsParams {};
/// let capped_settings = admit_dht_discovery_settings(
///     &settings_deps,
///     settings_params,
///     serde_json::json!({
///         "udp_bind_scope": "loopback_only",
///         "max_candidates_per_query": 32
///     }),
/// )
/// .expect("capped DHT settings admit");
/// let ok_plan = DiscoveryStagePlanParams::try_new(DiscoveryStagePlanParamsConstructorParams {
///     configured_sources: BTreeSet::from([DiscoveryIdentifier::Dht]),
///     admitted_peer_policy: DiscoveryAdmittedPeerPolicy::GlobalUnicast,
///     output_codec_kind: SwarmCodecKind::FieldFrame,
///     max_candidates_per_source: 32,
///     max_aggregated_candidates: 32,
///     minimum_seeder_map_settlement_tier: SettlementTierIdentifier::Soft,
/// })?;
/// let over_limit_plan =
///     DiscoveryStagePlanParams::try_new(DiscoveryStagePlanParamsConstructorParams {
///         configured_sources: BTreeSet::from([DiscoveryIdentifier::Dht]),
///         admitted_peer_policy: DiscoveryAdmittedPeerPolicy::GlobalUnicast,
///         output_codec_kind: SwarmCodecKind::EvmAbi,
///         max_candidates_per_source: 64,
///         max_aggregated_candidates: 64,
///         minimum_seeder_map_settlement_tier: SettlementTierIdentifier::Soft,
///     })?;
///
/// // Act
/// let static_out =
///     declare_dht_discovery(&deps, params, DeclareDhtDiscoveryPayload::StaticFullCapability)?;
/// let scoped_out = declare_dht_discovery(
///     &deps,
///     params,
///     DeclareDhtDiscoveryPayload::SettingsScoped(capped_settings),
/// )?;
/// let admitted = scoped_out.declaration.admits_plan_params(&ok_plan);
/// let refused = scoped_out.declaration.admits_plan_params(&over_limit_plan);
///
/// // Assert
/// assert_eq!(
///     static_out.declaration.scope_kind(),
///     DhtDiscoveryDeclarationScopeKind::StaticFullCapability
/// );
/// assert_eq!(
///     static_out
///         .declaration
///         .member_declaration()
///         .accepted_query_forms()
///         .len(),
///     DHT_DISCOVERY_ACCEPTED_QUERY_FORMS_COUNT
/// );
/// assert_eq!(
///     static_out
///         .declaration
///         .member_declaration()
///         .max_candidates_per_query(),
///     DHT_DISCOVERY_MAX_CANDIDATES_PER_QUERY_CEILING
/// );
/// assert_eq!(
///     scoped_out.declaration.scope_kind(),
///     DhtDiscoveryDeclarationScopeKind::SettingsScoped
/// );
/// assert_eq!(
///     scoped_out.declaration.udp_bind_scope(),
///     DhtUdpBindScope::LoopbackOnly
/// );
/// assert_eq!(admitted, Ok(()));
/// assert_eq!(
///     refused,
///     Err(
///         DhtDiscoveryDeclarationError::PlanCandidatesPerSourceExceedsDeclaration {
///             requested_limit: 64,
///             declared_limit: 32,
///         }
///     )
/// );
/// # Ok::<(), DhtDiscoveryDeclarationError>(())
/// ```
pub fn declare_dht_discovery(
    deps: &DeclareDhtDiscoveryDeps,
    params: DeclareDhtDiscoveryParams,
    payload: DeclareDhtDiscoveryPayload,
) -> DeclareDhtDiscoveryReturn {
    let DeclareDhtDiscoveryDeps {} = *deps;
    let DeclareDhtDiscoveryParams {} = params;

    let static_declaration = build_static_full_capability_declaration()?;
    let declaration = match payload {
        DeclareDhtDiscoveryPayload::StaticFullCapability => static_declaration,
        DeclareDhtDiscoveryPayload::SettingsScoped(settings) => {
            static_declaration.narrow_for_settings(&settings)?
        }
    };
    Ok(DeclareDhtDiscoverySuccessReturn { declaration })
}
