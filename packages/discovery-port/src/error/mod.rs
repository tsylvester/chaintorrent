//! Concrete-independent peer-discovery failure classifications (`DiscoveryDisposition` and `DiscoveryRefusalDetail`) and thread-safe `DiscoveryError` carrying uniquely owned opaque member sources over [`crate::declaration`], [`boundary_wrappers::idempotency_primitives`], [`protocol_products::merkle_commitment`], and [`protocol_products::swarm_locators`].
//!
//! This folder sits immediately above [`crate::declaration`] inside `discovery-port` with zero concrete or adapter dependencies and owns the concrete-independent failure disposition enum, non-authoritative source-isolation policy, closed family-level refusal details, validated non-empty exhausted-source failure map, and uniquely owned thread-safe `DiscoveryError` shared across `discovery-port` and its adapters.
//! Pairing `DiscoveryDisposition` with uniquely owned `Box<dyn std::error::Error + Send + Sync + 'static>` member sources or closed `DiscoveryRefusalDetail` values keeps `discovery-port` decoupled from `adapter-discovery-*` crates while preserving full member-error downcasting (including nested `ChainError` sources on `seeder_map`) with zero `Arc` or `Rc` reference sharing.
//! Classifying `ValueRefusal` and `PreEffectFailure` under `DiscoveryAggregationFailurePolicy::IsolateNonAuthoritativeSource` while classifying `SettledPostEffectFailure` and `AmbiguousInFlightFailure` under `AbortStageImmediately` lets concurrent multi-source discovery isolate unavailable or malformed non-authoritative adapters while sibling configured sources succeed (`SW-02`), without ever masking post-effect or ambiguous in-flight failures.
//! Collecting per-member failures into `NonEmptyDiscoverySourceFailures` when every configured non-authoritative source fails synthesizes the deterministic `Ord::max` `DiscoveryDisposition` across `DiscoveryIdentifier`-ordered entries and preserves every failing adapter's opaque member error or refusal detail intact without swallowing errors, while `DiscoveryEffectPosture::ReadOnlyNonIrreversible` over multi-use `SwarmLocatorProduct` inputs requires zero single-use recovery wrappers and admits zero raw secret bytes.
//!
//! Requirements:
//! - `SW-02@v2`
//!
//! Architectural surface and owned types:
//! - Closed domain, disposition, aggregation-policy, cause-kind, and refusal-kind identifiers (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, `Display` rendering `self.name()`), each exposing `ALL` in strictly ascending `Ord` and `wire_code` order, total canonical lowercase snake-case `const fn name(self) -> &'static str`, boundary text admission `try_from_name(name: &str)` (delegated by `TryFrom<&str>`), distinct nonzero `const fn wire_code(self) -> u8` (starting at `1_u8` with `0_u8` reserved and refused so zero-initialized buffers never alias a valid variant), and boundary wire-code admission `const fn try_from_wire_code(wire_code: u8)` (delegated by `TryFrom<u8>`) returning its public named two-arm admission return alias (`Result<<Identifier>, DiscoveryErrorIdentifierAdmissionError>`):
//!   - `DiscoveryErrorDomain` (`DiscoveryErrorDomainAdmissionReturn`; `Domain`, `Disposition`, `AggregationFailurePolicy`, `CauseKind`, `RefusalKind`, spellings `"domain"`, `"disposition"`, `"aggregation_failure_policy"`, `"cause_kind"`, `"refusal_kind"`, wire codes `1_u8..=5_u8`) typing unknown-spelling and unknown-wire-code refusals without holding closed-set domain names as text.
//!   - `DiscoveryDisposition` (`DiscoveryDispositionAdmissionReturn`; `ValueRefusal`, `PreEffectFailure`, `SettledPostEffectFailure`, `AmbiguousInFlightFailure`, spellings `"value_refusal"`, `"pre_effect_failure"`, `"settled_post_effect_failure"`, `"ambiguous_in_flight_failure"`, wire codes `1_u8..=4_u8`), declaring all four concrete-independent family dispositions in ascending severity so `Ord::max` yields the stage disposition across concurrent non-authoritative source failures, and exposing `const fn aggregation_policy(self) -> DiscoveryAggregationFailurePolicy`.
//!   - `DiscoveryAggregationFailurePolicy` (`DiscoveryAggregationFailurePolicyAdmissionReturn`; `IsolateNonAuthoritativeSource`, `AbortStageImmediately`, spellings `"isolate_non_authoritative_source"`, `"abort_stage_immediately"`, wire codes `1_u8`, `2_u8`) governing whether a single member failure is isolated while sibling configured sources remain (`ValueRefusal`, `PreEffectFailure`) or aborts stage aggregation fail-closed (`SettledPostEffectFailure`, `AmbiguousInFlightFailure`).
//!   - `DiscoveryErrorCauseKind` (`DiscoveryErrorCauseKindAdmissionReturn`; `OpaqueMemberSource`, `FamilyRefusalDetail`, `ExhaustedNonAuthoritativeSources`, spellings `"opaque_member_source"`, `"family_refusal_detail"`, `"exhausted_non_authoritative_sources"`, wire codes `1_u8..=3_u8`) classifying `DiscoveryError` causes as canonical identifiers for structured instrumentation events without `Debug` formatting.
//!   - `DiscoveryRefusalKind` (`DiscoveryRefusalKindAdmissionReturn`, wire codes `1_u8..=15_u8`) enumerating `ReceiptFormRefusal`, `UnselectedIdentifier`, `ReplayedFailure`, `LiveLeaseConflict`, `KeyPayloadMismatch`, `AlreadyClaimedSingleUseOutput`, `UnsupportedResumeEnvelope`, `Declaration`, `SwarmLocators`, `SourceAggregation`, `QueryObjectRootMismatch`, `CandidateObjectRootMismatch`, `CandidateCommitmentSchemeMismatch`, `CandidateSourceAttributionMismatch`, and `DisallowedCandidatePeerEndpoint` with matching lowercase snake-case spellings.
//! - Closed slot-form mismatch descriptor and typed auxiliary admission and aggregation errors:
//!   - `DiscoveryReceiptSlotFormMismatch` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`): `InputLocatorQuery { slot: DiscoveryInputSlot, received_form: DiscoveryLocatorQueryForm }`, `MemberCandidateBatch { slot: DiscoveryOutputSlot, expected_form: DiscoveryMemberOutputForm, received_form: DiscoveryMemberOutputForm }`, and `StageCandidatePeerSet { slot: DiscoveryOutputSlot, expected_form: DiscoveryCandidatePeerSetForm, received_form: DiscoveryCandidatePeerSetForm }` over [`crate::declaration`], carrying slot identity as typed identifiers rather than `&'static str`.
//!   - `DiscoveryErrorIdentifierAdmissionError` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`, returning `None` from `std::error::Error::source`): `IdentifierName { domain: DiscoveryErrorDomain, unrecognized_name: String }` and `WireCode { domain: DiscoveryErrorDomain, wire_code: u8 }`.
//!   - `DiscoverySourceAggregationError` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`, returning `None` from `std::error::Error::source`): `EmptySourceFailures`, `NestedExhaustedSources { member: DiscoveryIdentifier }`, and `MemberKeyMismatch { expected_member: DiscoveryIdentifier, actual_member: DiscoveryIdentifier }`.
//! - Closed family-level refusal detail `DiscoveryRefusalDetail` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`), used wherever no live opaque member error exists:
//!   - Canonical family-level refusal variants: `ReceiptFormRefusal { mismatch: DiscoveryReceiptSlotFormMismatch }`, `UnselectedIdentifier { identifier: DiscoveryIdentifier }`, `ReplayedFailure { outcome: ObservedSettlementOutcome }` (carrying narrowed data-only lease-fenced settled-failure record `ObservedSettlementOutcome` from [`boundary_wrappers::idempotency_primitives`] with zero stored errors, error strings, error codes, or raw secrets, excluding `OutputProducts` envelopes by type), `LiveLeaseConflict`, `KeyPayloadMismatch`, and `AlreadyClaimedSingleUseOutput`.
//!   - Envelope and boundary-error propagation variants: `UnsupportedResumeEnvelope { idempotency_key: StageIdempotencyKey, effect_posture: DiscoveryEffectPosture }` (refusing `DiscoveryInvocationEnvelope::ResumeByKey` on read-only non-irreversible discovery calls over [`boundary_wrappers::idempotency_primitives`] and [`crate::declaration`]), `Declaration(DiscoveryDeclarationError)`, `SwarmLocators(SwarmLocatorsError)` (over [`protocol_products::swarm_locators`]), and `SourceAggregation(DiscoverySourceAggregationError)`.
//!   - Swarm-object commitment and non-authoritative peer-admission refusal variants: `QueryObjectRootMismatch { expected_root: MerkleRoot, actual_root: MerkleRoot }` (over `MerkleRoot` from [`protocol_products::merkle_commitment`] when multi-homed query locators address distinct swarm objects), `CandidateObjectRootMismatch { source: DiscoveryIdentifier, expected_root: MerkleRoot, actual_root: MerkleRoot }`, `CandidateCommitmentSchemeMismatch { source: DiscoveryIdentifier, expected_scheme_id: CommitmentSchemeId, actual_scheme_id: CommitmentSchemeId }`, `CandidateSourceAttributionMismatch { expected_source: DiscoveryIdentifier, actual_source_id: DiscoverySourceId }`, and `DisallowedCandidatePeerEndpoint { source: DiscoveryIdentifier, required_policy: CandidatePeerPolicy, endpoint_kind: CandidatePeerEndpointKind, ip_reachability: Option<PeerIpReachability> }`.
//!   - Operations: `const fn kind(&self) -> DiscoveryRefusalKind` and `fn inner_error_source(&self) -> Option<&(dyn std::error::Error + 'static)>` (delegating to `Some(inner)` on `Declaration`, `SwarmLocators`, and `SourceAggregation`, and returning `None` on all pure data refusal variants).
//! - Named collection and opaque-source aliases, single-source failures, non-empty exhausted-source sets, and uniquely owned pointer-sized thread-safe `DiscoveryError` (zero `Arc` or `Rc`, zero concrete-specific variants, zero raw secrets):
//!   - Public aliases: `OpaqueDiscoveryMemberSource` (`Box<dyn std::error::Error + Send + Sync + 'static>`), `DiscoveryCandidateSourceFailureMap` (`BTreeMap<DiscoveryIdentifier, DiscoveryError>`), `DiscoverySourceFailureMap` (`BTreeMap<DiscoveryIdentifier, DiscoverySourceFailure>`), and `NonEmptyDiscoverySourceFailuresTryNewReturn` (`Result<NonEmptyDiscoverySourceFailures, DiscoverySourceAggregationError>`).
//!   - `DiscoverySourceFailure` (`Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`, `!Clone`):
//!     - Constructed via `DiscoverySourceFailure::from_member_source(params: DiscoveryMemberSourceErrorParams)` (`{ pub disposition: DiscoveryDisposition, pub member: DiscoveryIdentifier, pub source: OpaqueDiscoveryMemberSource }`) or `DiscoverySourceFailure::from_refusal_detail(params: DiscoveryMemberRefusalErrorParams)` (`{ pub disposition: DiscoveryDisposition, pub member: DiscoveryIdentifier, pub detail: DiscoveryRefusalDetail }`).
//!     - Exposes `const fn member(&self) -> DiscoveryIdentifier`, `const fn disposition(&self) -> DiscoveryDisposition`, `const fn aggregation_policy(&self) -> DiscoveryAggregationFailurePolicy`, `const fn cause_kind(&self) -> DiscoveryErrorCauseKind` (`OpaqueMemberSource` or `FamilyRefusalDetail`), `const fn refusal_detail(&self) -> Option<&DiscoveryRefusalDetail>`, and `fn downcast_member_source<E: std::error::Error + 'static>(&self) -> Option<&E>`, comparing outer fields `(member, disposition, cause_kind, refusal_detail)` in `PartialEq` without inspecting opaque boxed source contents.
//!   - `NonEmptyDiscoverySourceFailures` (`NonEmptyDiscoverySourceFailuresConstructorParams { pub failures: DiscoveryCandidateSourceFailureMap }`, `ValidatedDiscoverySourceFailuresParams { pub primary: DiscoverySourceFailure, pub additional: Vec<DiscoverySourceFailure> }`, `Debug`, `PartialEq`, `Eq`, `Display`, `Send + Sync + 'static`, `!Clone`):
//!     - Constructed at candidate-map boundaries via `NonEmptyDiscoverySourceFailures::try_new` (refusing empty maps `EmptySourceFailures`, nested `ExhaustedNonAuthoritativeSources` entries `NestedExhaustedSources { member }`, and `Some(actual_member)` entries disagreeing with their map key `MemberKeyMismatch { expected_member, actual_member }`, while moving each single-source failure under its `DiscoveryIdentifier` key `MIN_CONFIGURED_DISCOVERY_SOURCES..=MAX_CONFIGURED_DISCOVERY_SOURCES` from [`crate::declaration`] and synthesizing `disposition` via `Ord::max`), or infallibly from validated single-source failures via `NonEmptyDiscoverySourceFailures::from_source_failures(params: ValidatedDiscoverySourceFailuresParams) -> Self`.
//!     - Exposes `const fn disposition(&self) -> DiscoveryDisposition`, `const fn aggregation_policy(&self) -> DiscoveryAggregationFailurePolicy`, `fn failure_count(&self) -> usize`, `const fn failures(&self) -> &DiscoverySourceFailureMap`, `fn failed_members(&self) -> BTreeSet<DiscoveryIdentifier>`, `fn get(&self, member: DiscoveryIdentifier) -> Option<&DiscoverySourceFailure>`, `fn minimum_ordered_failure(&self) -> &DiscoverySourceFailure`, and `fn downcast_member_source<E: std::error::Error + 'static>(&self, member: DiscoveryIdentifier) -> Option<&E>`.
//!   - `DiscoveryError` (`Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`, `!Clone`):
//!     - Holds its private `DiscoveryErrorRepr` behind `Box` indirection (`repr: Box<DiscoveryErrorRepr>`) so `std::mem::size_of::<DiscoveryError>() == std::mem::size_of::<usize>()` (`<= 128` bytes, keeping every `Result<_, DiscoveryError>` return signature across `discovery-port` and downstream adapters within `clippy::result_large_err` bounds even when `DiscoveryRefusalDetail` carries dual `64`-byte `MerkleRoot` fields, while preserving unique `!Clone` ownership with zero `Arc` or `Rc`).
//!     - Constructed via `DiscoveryError::from_member_source(params: DiscoveryMemberSourceErrorParams)`, `DiscoveryError::from_refusal_detail(params: DiscoveryRefusalDetailErrorParams)` (`{ pub disposition: DiscoveryDisposition, pub member: Option<DiscoveryIdentifier>, pub detail: DiscoveryRefusalDetail }`), or `DiscoveryError::from_exhausted_sources(params: DiscoveryExhaustedSourcesErrorParams)` (`{ pub exhausted: NonEmptyDiscoverySourceFailures }`).
//!     - Exposes `const fn disposition(&self) -> DiscoveryDisposition`, `const fn aggregation_policy(&self) -> DiscoveryAggregationFailurePolicy`, `const fn cause_kind(&self) -> DiscoveryErrorCauseKind`, `const fn member(&self) -> Option<DiscoveryIdentifier>`, `const fn refusal_detail(&self) -> Option<&DiscoveryRefusalDetail>`, `const fn refusal_kind(&self) -> Option<DiscoveryRefusalKind>`, `const fn exhausted_sources(&self) -> Option<&NonEmptyDiscoverySourceFailures>`, `fn source_failure(&self, member: DiscoveryIdentifier) -> Option<&DiscoverySourceFailure>`, `fn downcast_member_source<E: std::error::Error + 'static>(&self) -> Option<&E>`, and `fn downcast_source_member_error<E: std::error::Error + 'static>(&self, member: DiscoveryIdentifier) -> Option<&E>`.
//!     - Implements outer `PartialEq` and `Eq` over `(disposition, cause_kind, member, refusal_detail, exhausted_sources)` while treating two `OpaqueMemberSource` instances with matching `(disposition, member)` as outer-equal, renders canonical identifier spellings in `Display` without `Debug` formatting, and delegates `std::error::Error::source` to `Some(source.as_ref())` on `OpaqueMemberSource`, `detail.inner_error_source()` on `FamilyRefusalDetail`, and `Some(exhausted.minimum_ordered_failure())` on `ExhaustedNonAuthoritativeSources`.
//! - Behind `#[cfg(any(test, feature = "test-support"))]`:
//!   - Concrete thread-safe sample member error `SampleOpaqueDiscoveryMemberError { pub member: DiscoveryIdentifier, pub sequence: u32 }` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`) with `SampleOpaqueDiscoveryMemberErrorOverrides` and `build_sample_opaque_discovery_member_error`.
//!   - Standard `<Type>Overrides` and `build_<type>` builders for every owned struct and parameter struct (`DiscoveryMemberSourceErrorParams`, `DiscoveryMemberRefusalErrorParams`, `DiscoveryRefusalDetailErrorParams`, `DiscoveryExhaustedSourcesErrorParams`, `DiscoverySourceFailure`, `NonEmptyDiscoverySourceFailuresConstructorParams`, `ValidatedDiscoverySourceFailuresParams`, `NonEmptyDiscoverySourceFailures`, and `DiscoveryError`, plus convenience cause-specific builders `build_refusal_discovery_error` and `build_exhausted_discovery_error`).
//!
//! Branches (canonical `Ord` and `ALL` ordering on `DiscoveryErrorDomain`, `DiscoveryDisposition`, `DiscoveryAggregationFailurePolicy`, `DiscoveryErrorCauseKind`, `DiscoveryRefusalKind`, and `DiscoveryReceiptSlotFormMismatch`):
//! - `BRANCH-CLOSED-SET-ORDER`: Condition: `ALL` slices on the five unit-variant identifier enums and representative variant sequences on `DiscoveryReceiptSlotFormMismatch` are compared under `Ord` and inserted into `BTreeSet`.
//!   Decision: derived `Ord` ranks every closed-set variant in strictly ascending declaration and `wire_code` order (`1_u8..=N_u8`) and orders parameterized `DiscoveryReceiptSlotFormMismatch` values by variant then declared fields.
//!   Dependency: `Ord::cmp` and each identifier enum's `wire_code`.
//!   Outcome: `ALL` and `BTreeSet` iteration orders match identically with strictly ascending `wire_code` values.
//!
//! Branches (`name` and `Display::fmt` on `DiscoveryErrorDomain`, `DiscoveryDisposition`, `DiscoveryAggregationFailurePolicy`, `DiscoveryErrorCauseKind`, `DiscoveryRefusalKind`):
//! - `BRANCH-IDENTIFIER-SPELLING`: Condition: any closed variant of an owned identifier enum is queried via `name(self)` or formatted via `Display::fmt`.
//!   Decision: exhaustive `match` maps each closed variant to its distinct static lowercase snake-case `&'static str` spelling, and `Display::fmt` writes `self.name()` directly with zero `Debug` formatting.
//!   Dependency: none (`Display::fmt` delegates to `<Identifier>::name` and `std::fmt::Formatter::write_str`).
//!   Outcome: returns or writes the variant's distinct canonical static `&'static str` spelling.
//!
//! Branches (`try_from_name` and `TryFrom<&str>` on `DiscoveryErrorDomain`, `DiscoveryDisposition`, `DiscoveryAggregationFailurePolicy`, `DiscoveryErrorCauseKind`, `DiscoveryRefusalKind`):
//! - `BRANCH-IDENTIFIER-ADMIT-KNOWN-NAME`: Condition: boundary `name` equals the declared spelling of one variant in the target identifier's `ALL` slice.
//!   Decision: total spelling scan across `ALL` selects the unique variant whose `name()` equals `name`.
//!   Dependency: `<Identifier>::name`.
//!   Outcome: returns `Ok(variant)`.
//! - `BRANCH-IDENTIFIER-REFUSE-UNKNOWN-NAME`: Condition: boundary `name` matches no variant in the target identifier's `ALL` slice.
//!   Decision: spelling scan exhausts `ALL` without a match and fails closed with the target's typed `DiscoveryErrorDomain`.
//!   Dependency: `<Identifier>::name`.
//!   Outcome: returns `Err(DiscoveryErrorIdentifierAdmissionError::IdentifierName { domain, unrecognized_name: name.to_owned() })`.
//!
//! Branches (`wire_code` on `DiscoveryErrorDomain`, `DiscoveryDisposition`, `DiscoveryAggregationFailurePolicy`, `DiscoveryErrorCauseKind`, `DiscoveryRefusalKind`):
//! - `BRANCH-IDENTIFIER-WIRE-CODE`: Condition: any closed variant of an owned identifier enum is queried via `wire_code(self)`.
//!   Decision: exhaustive `match` maps each closed variant to its distinct nonzero `u8` wire code starting at `1_u8` in declaration order.
//!   Dependency: none.
//!   Outcome: returns the variant's distinct nonzero `u8` wire code.
//!
//! Branches (`try_from_wire_code` and `TryFrom<u8>` on `DiscoveryErrorDomain`, `DiscoveryDisposition`, `DiscoveryAggregationFailurePolicy`, `DiscoveryErrorCauseKind`, `DiscoveryRefusalKind`):
//! - `BRANCH-IDENTIFIER-ADMIT-KNOWN-WIRE-CODE`: Condition: `wire_code` lies within `1_u8..=N_u8` for the target identifier enum.
//!   Decision: exhaustive `match` maps the nonzero wire code to its unique closed variant.
//!   Dependency: none.
//!   Outcome: returns `Ok(variant)`.
//! - `BRANCH-IDENTIFIER-REFUSE-UNKNOWN-WIRE-CODE`: Condition: `wire_code == 0_u8` or `wire_code > N_u8` for the target identifier enum.
//!   Decision: refuses zero-initialized sentinel and out-of-range wire codes fail-closed with the target's typed `DiscoveryErrorDomain`.
//!   Dependency: none.
//!   Outcome: returns `Err(DiscoveryErrorIdentifierAdmissionError::WireCode { domain, wire_code })`.
//!
//! Branches (`DiscoveryDisposition::aggregation_policy`):
//! - `BRANCH-DISPOSITION-ISOLATE-NON-AUTHORITATIVE`: Condition: `self` is `DiscoveryDisposition::ValueRefusal` or `DiscoveryDisposition::PreEffectFailure`.
//!   Decision: exhaustive `match` classifies pre-effect and value refusals as non-authoritative source failures eligible for isolation while sibling configured discovery sources remain (`SW-02`).
//!   Dependency: none.
//!   Outcome: returns `DiscoveryAggregationFailurePolicy::IsolateNonAuthoritativeSource`.
//! - `BRANCH-DISPOSITION-ABORT-STAGE-IMMEDIATELY`: Condition: `self` is `DiscoveryDisposition::SettledPostEffectFailure` or `DiscoveryDisposition::AmbiguousInFlightFailure`.
//!   Decision: exhaustive `match` classifies settled post-effect and ambiguous in-flight dispositions as immediate fail-closed stage aborts.
//!   Dependency: none.
//!   Outcome: returns `DiscoveryAggregationFailurePolicy::AbortStageImmediately`.
//!
//! Branches (`DiscoveryRefusalDetail::kind` and `DiscoveryRefusalDetail::inner_error_source`):
//! - `BRANCH-REFUSAL-DETAIL-KIND@v2`: Condition: `self` is any of the fifteen closed `DiscoveryRefusalDetail` variants (including `ReplayedFailure { outcome: ObservedSettlementOutcome }`).
//!   Decision: exhaustive `match` maps each refusal detail variant to its corresponding `DiscoveryRefusalKind` identifier.
//!   Dependency: none.
//!   Outcome: returns the variant's matching `DiscoveryRefusalKind`.
//! - `BRANCH-REFUSAL-DETAIL-INNER-SOURCE-PRESENT`: Condition: `self` is `DiscoveryRefusalDetail::Declaration(inner)`, `DiscoveryRefusalDetail::SwarmLocators(inner)`, or `DiscoveryRefusalDetail::SourceAggregation(inner)`.
//!   Decision: exhaustive `match` surfaces the wrapped typed error unchanged as an `&dyn std::error::Error` source.
//!   Dependency: none.
//!   Outcome: returns `Some(inner)` coerced to `&(dyn std::error::Error + 'static)`.
//! - `BRANCH-REFUSAL-DETAIL-INNER-SOURCE-ABSENT@v2`: Condition: `self` is any pure data refusal variant of `DiscoveryRefusalDetail` (`ReceiptFormRefusal`, `UnselectedIdentifier`, `ReplayedFailure { outcome: ObservedSettlementOutcome }`, `LiveLeaseConflict`, `KeyPayloadMismatch`, `AlreadyClaimedSingleUseOutput`, `UnsupportedResumeEnvelope`, `QueryObjectRootMismatch`, `CandidateObjectRootMismatch`, `CandidateCommitmentSchemeMismatch`, `CandidateSourceAttributionMismatch`, or `DisallowedCandidatePeerEndpoint`).
//!   Decision: exhaustive `match` confirms zero inner `std::error::Error` object underlies the data refusal detail.
//!   Dependency: none.
//!   Outcome: returns `None`.
//!
//! Branches (`Display::fmt` and `std::error::Error::source` on `DiscoveryErrorIdentifierAdmissionError`, `DiscoverySourceAggregationError`, and `Display::fmt` on `DiscoveryRefusalDetail`):
//! - `BRANCH-AUXILIARY-ERROR-DISPLAY-AND-SOURCE@v2`: Condition: any variant of `DiscoveryErrorIdentifierAdmissionError`, `DiscoverySourceAggregationError`, or `DiscoveryRefusalDetail` (including `ReplayedFailure { outcome: ObservedSettlementOutcome }`) is formatted via `Display::fmt`, or `std::error::Error::source` is queried on `DiscoveryErrorIdentifierAdmissionError` or `DiscoverySourceAggregationError`.
//!   Decision: exhaustive `match` renders canonical identifier spellings (`name()`), wire codes, lease-fenced `ObservedSettlementOutcome` record metadata (`record_version().name()`, `fencing_token()`, `settled_at_unix_millis()`, `observation().fact_kind().name()`, `observation().observed_at_unix_millis()`), or inner `Display` text with zero `Debug` output and zero raw fact or secret bytes, and returns `None` from `std::error::Error::source` on the leaf admission and aggregation error enums.
//!   Dependency: identifier `name()` and `wire_code()` accessors, `ObservedSettlementOutcome` projections from [`boundary_wrappers::idempotency_primitives`], and inner `Display::fmt` implementations.
//!   Outcome: formats deterministic human-readable refusal text and returns `None` from leaf `Error::source`.
//!
//! Branches (`DiscoverySourceFailure::from_member_source`, `DiscoverySourceFailure::from_refusal_detail`, and `DiscoverySourceFailure` accessors):
//! - `BRANCH-SOURCE-FAILURE-FROM-MEMBER-SOURCE`: Condition: `params: DiscoveryMemberSourceErrorParams` supplies `(disposition, member, source)`.
//!   Decision: stores `disposition`, `member`, and uniquely owned `source` inside private fields under the opaque-member-source arm.
//!   Dependency: `DiscoveryDisposition::aggregation_policy`.
//!   Outcome: returns `DiscoverySourceFailure` with `member() == params.member`, `disposition() == params.disposition`, `aggregation_policy() == params.disposition.aggregation_policy()`, `cause_kind() == DiscoveryErrorCauseKind::OpaqueMemberSource`, and `refusal_detail() == None`.
//! - `BRANCH-SOURCE-FAILURE-FROM-REFUSAL-DETAIL`: Condition: `params: DiscoveryMemberRefusalErrorParams` supplies `(disposition, member, detail)`.
//!   Decision: stores `disposition`, `member`, and `detail` inside private fields under the family-refusal-detail arm.
//!   Dependency: `DiscoveryDisposition::aggregation_policy`.
//!   Outcome: returns `DiscoverySourceFailure` with `member() == params.member`, `disposition() == params.disposition`, `aggregation_policy() == params.disposition.aggregation_policy()`, `cause_kind() == DiscoveryErrorCauseKind::FamilyRefusalDetail`, and `refusal_detail() == Some(&detail)`.
//!
//! Branches (`DiscoverySourceFailure::downcast_member_source` and `std::error::Error::source` on `DiscoverySourceFailure`):
//! - `BRANCH-SOURCE-FAILURE-DOWNCAST-MATCH`: Condition: `self` holds an `OpaqueMemberSource` whose dynamic runtime type is `E: std::error::Error + 'static`.
//!   Decision: `source.downcast_ref::<E>()` recovers `&E` by shared reference while `std::error::Error::source` returns `Some(source.as_ref())`.
//!   Dependency: `<dyn std::error::Error + 'static>::downcast_ref`.
//!   Outcome: `downcast_member_source::<E>()` returns `Some(&E)` and `std::error::Error::source()` returns `Some(source.as_ref())`.
//! - `BRANCH-SOURCE-FAILURE-DOWNCAST-MISMATCH-OR-REFUSAL`: Condition: `self` holds an `OpaqueMemberSource` of a concrete error type other than `E`, or holds a `FamilyRefusalDetail`.
//!   Decision: `downcast_ref::<E>()` returns `None` on concrete type mismatch, and `FamilyRefusalDetail` returns `None` from `downcast_member_source` while delegating `std::error::Error::source` to `detail.inner_error_source()`.
//!   Dependency: `<dyn std::error::Error + 'static>::downcast_ref` and `DiscoveryRefusalDetail::inner_error_source`.
//!   Outcome: `downcast_member_source::<E>()` returns `None`, and `std::error::Error::source()` returns `Some(source.as_ref())` on opaque type mismatch or `detail.inner_error_source()` on `FamilyRefusalDetail`.
//!
//! Branches (`PartialEq::eq` and `Display::fmt` on `DiscoverySourceFailure`):
//! - `BRANCH-SOURCE-FAILURE-OUTER-EQUALITY-AND-DISPLAY`: Condition: two `DiscoverySourceFailure` instances are compared via `PartialEq::eq` or formatted via `Display::fmt`.
//!   Decision: `PartialEq::eq` checks `self.member == other.member && self.disposition == other.disposition`, returning `true` when both hold `OpaqueMemberSource`, comparing `detail == other_detail` when both hold `FamilyRefusalDetail`, and returning `false` across differing cause kinds; `Display::fmt` renders canonical `member.name()`, `disposition.name()`, and `cause_kind().name()` or `detail` with zero `Debug` formatting.
//!   Dependency: `DiscoveryIdentifier::name`, `DiscoveryDisposition::name`, `DiscoveryErrorCauseKind::name`, and `DiscoveryRefusalDetail` `PartialEq` and `Display`.
//!   Outcome: returns deterministic outer equality boolean or writes secret-free canonical identifier text.
//!
//! Branches (`NonEmptyDiscoverySourceFailures::try_new` and `NonEmptyDiscoverySourceFailures::from_source_failures`):
//! - `BRANCH-EXHAUSTED-SOURCES-TRY-NEW-EMPTY`: Condition: `params.failures.is_empty()`.
//!   Decision: fails closed before disposition synthesis because exhausted non-authoritative aggregation requires at least `MIN_CONFIGURED_DISCOVERY_SOURCES` (`1`) failing configured source.
//!   Dependency: `BTreeMap::is_empty`.
//!   Outcome: returns `Err(DiscoverySourceAggregationError::EmptySourceFailures)`.
//! - `BRANCH-EXHAUSTED-SOURCES-TRY-NEW-NESTED-EXHAUSTED`: Condition: `params.failures` is non-empty and an entry `(member, err)` in ascending `DiscoveryIdentifier` order has `err.cause_kind() == DiscoveryErrorCauseKind::ExhaustedNonAuthoritativeSources`.
//!   Decision: refuses nested exhausted-source aggregates under a single `DiscoveryIdentifier` key.
//!   Dependency: `DiscoveryError::cause_kind`.
//!   Outcome: returns `Err(DiscoverySourceAggregationError::NestedExhaustedSources { member })`.
//! - `BRANCH-EXHAUSTED-SOURCES-TRY-NEW-MEMBER-KEY-MISMATCH`: Condition: `params.failures` is non-empty, contains zero preceding nested exhausted entries, and an entry `(expected_member, err)` carries `err.member() == Some(actual_member)` where `actual_member != expected_member`.
//!   Decision: refuses inconsistent member attribution between the `BTreeMap` key and the entry's carried `DiscoveryIdentifier`.
//!   Dependency: `DiscoveryError::member`.
//!   Outcome: returns `Err(DiscoverySourceAggregationError::MemberKeyMismatch { expected_member, actual_member })`.
//! - `BRANCH-EXHAUSTED-SOURCES-TRY-NEW-VALID`: Condition: `params.failures` contains `1..=MAX_CONFIGURED_DISCOVERY_SOURCES` single-source entries where every entry has `cause_kind() != ExhaustedNonAuthoritativeSources` and `err.member().is_none_or(|m| m == map_key)`.
//!   Decision: moves each entry's opaque source or refusal detail into a `DiscoverySourceFailure` attributed to `map_key` inside `BTreeMap<DiscoveryIdentifier, DiscoverySourceFailure>` and computes `synthesized_disposition` via `Ord::max` across all entries.
//!   Dependency: `Ord::max` on `DiscoveryDisposition`.
//!   Outcome: returns `Ok(NonEmptyDiscoverySourceFailures)` preserving every failing source's opaque member error or refusal detail intact.
//! - `BRANCH-EXHAUSTED-SOURCES-FROM-SOURCE-FAILURES`: Condition: `NonEmptyDiscoverySourceFailures::from_source_failures(params: ValidatedDiscoverySourceFailuresParams)` receives `primary: DiscoverySourceFailure` and `additional: Vec<DiscoverySourceFailure>`.
//!   Decision: inserts `params.primary` keyed by `params.primary.member()` into `DiscoverySourceFailureMap` and inserts each `failure` in `params.additional` whose `failure.member()` is not yet present (retaining first-occurrence attribution per `DiscoveryIdentifier` across `1..=MAX_CONFIGURED_DISCOVERY_SOURCES`), folding `synthesized_disposition` via `Ord::max` across all retained entries with zero runtime error branch.
//!   Dependency: `DiscoverySourceFailure::member`, `DiscoverySourceFailure::disposition`, and `Ord::max` on `DiscoveryDisposition`.
//!   Outcome: returns `NonEmptyDiscoverySourceFailures` holding the non-empty `DiscoveryIdentifier`-keyed failure map and exact `Ord::max` synthesized `DiscoveryDisposition`.
//!
//! Branches (`NonEmptyDiscoverySourceFailures` inspection, downcasting, `PartialEq::eq`, and `Display::fmt`):
//! - `BRANCH-EXHAUSTED-SOURCES-INSPECT-AND-DOWNCAST-HIT`: Condition: `NonEmptyDiscoverySourceFailures` is inspected via `disposition`, `aggregation_policy`, `failure_count`, `failures`, `failed_members`, `minimum_ordered_failure`, `get(member)`, or `downcast_member_source::<E>(member)` for a present `member` holding an opaque `E`.
//!   Decision: returns precomputed `synthesized_disposition` and its `aggregation_policy()`, borrows the guaranteed `Ord`-minimum `BTreeMap` value in `minimum_ordered_failure`, and delegates `downcast_member_source::<E>(member)` to the matching entry's `DiscoverySourceFailure::downcast_member_source::<E>()`.
//!   Dependency: `DiscoveryDisposition::aggregation_policy`, `BTreeMap::get`, and `DiscoverySourceFailure::downcast_member_source`.
//!   Outcome: returns the synthesized `DiscoveryDisposition`, `&DiscoverySourceFailure`, `BTreeSet<DiscoveryIdentifier>`, and `Some(&E)`.
//! - `BRANCH-EXHAUSTED-SOURCES-INSPECT-AND-DOWNCAST-MISS`: Condition: `get(member)` or `downcast_member_source::<E>(member)` queries an absent `DiscoveryIdentifier` or a non-matching error type `E`, or `NonEmptyDiscoverySourceFailures` is compared via `PartialEq::eq` or formatted via `Display::fmt`.
//!   Decision: returns `None` when `member` is absent or holds another cause/type, compares `(synthesized_disposition, failures)` in `PartialEq::eq`, and formats `synthesized_disposition.name()` alongside `DiscoveryIdentifier::name`-ordered entries in `Display::fmt`.
//!   Dependency: `BTreeMap::get`, `DiscoverySourceFailure::downcast_member_source`, and `DiscoverySourceFailure` `PartialEq` and `Display`.
//!   Outcome: returns `None` on absent or mismatched downcast, deterministic outer map equality, or canonical `Display` text.
//!
//! Branches (`DiscoveryError::from_member_source`, `DiscoveryError::from_refusal_detail`, `DiscoveryError::from_exhausted_sources`, and `DiscoveryError` inspection accessors):
//! - `BRANCH-DISCOVERY-ERROR-FROM-MEMBER-SOURCE@v2`: Condition: `DiscoveryError::from_member_source(params)` receives `DiscoveryMemberSourceErrorParams { disposition, member, source }`.
//!   Decision: boxes `DiscoveryErrorRepr::OpaqueMemberSource(DiscoverySourceFailure::from_member_source(params))` inside `repr: Box<DiscoveryErrorRepr>` so `std::mem::size_of::<DiscoveryError>() == std::mem::size_of::<usize>()` (`<= 128` bytes).
//!   Dependency: `DiscoverySourceFailure::from_member_source` and `DiscoveryDisposition::aggregation_policy`.
//!   Outcome: returns pointer-sized `DiscoveryError` with `disposition() == params.disposition`, `aggregation_policy() == params.disposition.aggregation_policy()`, `cause_kind() == DiscoveryErrorCauseKind::OpaqueMemberSource`, `member() == Some(params.member)`, `refusal_detail() == None`, `refusal_kind() == None`, `exhausted_sources() == None`, and `source_failure(id)` returning `Some(&failure)` iff `id == params.member`.
//! - `BRANCH-DISCOVERY-ERROR-FROM-REFUSAL-DETAIL@v2`: Condition: `DiscoveryError::from_refusal_detail(params)` receives `DiscoveryRefusalDetailErrorParams { disposition, member, detail }` (including `ReplayedFailure { outcome: ObservedSettlementOutcome }` and dual-`MerkleRoot` refusal variants).
//!   Decision: boxes `DiscoveryErrorRepr::FamilyRefusalDetail { disposition, member, detail }` inside `repr: Box<DiscoveryErrorRepr>` so `std::mem::size_of::<DiscoveryError>() == std::mem::size_of::<usize>()` (`<= 128` bytes).
//!   Dependency: `DiscoveryDisposition::aggregation_policy` and `DiscoveryRefusalDetail::kind`.
//!   Outcome: returns pointer-sized `DiscoveryError` with `disposition() == params.disposition`, `aggregation_policy() == params.disposition.aggregation_policy()`, `cause_kind() == DiscoveryErrorCauseKind::FamilyRefusalDetail`, `member() == params.member`, `refusal_detail() == Some(&detail)`, `refusal_kind() == Some(detail.kind())`, `exhausted_sources() == None`, and `source_failure(_)` returning `None`.
//! - `BRANCH-DISCOVERY-ERROR-FROM-EXHAUSTED-SOURCES@v2`: Condition: `DiscoveryError::from_exhausted_sources(params)` receives `DiscoveryExhaustedSourcesErrorParams { exhausted }` carrying a validated `NonEmptyDiscoverySourceFailures`.
//!   Decision: boxes `DiscoveryErrorRepr::ExhaustedNonAuthoritativeSources(exhausted)` inside `repr: Box<DiscoveryErrorRepr>`, adopting `exhausted.disposition()` and `member() == None` within pointer-sized `DiscoveryError`.
//!   Dependency: `NonEmptyDiscoverySourceFailures::disposition`, `NonEmptyDiscoverySourceFailures::aggregation_policy`, and `NonEmptyDiscoverySourceFailures::get`.
//!   Outcome: returns pointer-sized `DiscoveryError` with `disposition() == exhausted.disposition()`, `aggregation_policy() == exhausted.aggregation_policy()`, `cause_kind() == DiscoveryErrorCauseKind::ExhaustedNonAuthoritativeSources`, `member() == None`, `refusal_detail() == None`, `refusal_kind() == None`, `exhausted_sources() == Some(&exhausted)`, and `source_failure(id) == exhausted.get(id)`.
//!
//! Branches (`DiscoveryError::downcast_member_source` and `DiscoveryError::downcast_source_member_error`):
//! - `BRANCH-DISCOVERY-ERROR-DOWNCAST-DIRECT-MATCH`: Condition: `self` is an `OpaqueMemberSource` `DiscoveryError` attributed to `member_id` holding concrete error `E: std::error::Error + 'static`.
//!   Decision: `downcast_member_source::<E>()` delegates directly to the inner `DiscoverySourceFailure::downcast_member_source::<E>()`, and `downcast_source_member_error::<E>(member_id)` verifies `failure.member() == member_id` before downcasting.
//!   Dependency: `DiscoverySourceFailure::member` and `DiscoverySourceFailure::downcast_member_source`.
//!   Outcome: both `downcast_member_source::<E>()` and `downcast_source_member_error::<E>(member_id)` return `Some(&E)`.
//! - `BRANCH-DISCOVERY-ERROR-DOWNCAST-EXHAUSTED-MATCH`: Condition: `self` is an `ExhaustedNonAuthoritativeSources` `DiscoveryError` whose entry for `member_id` holds concrete error `E: std::error::Error + 'static`.
//!   Decision: `downcast_member_source::<E>()` returns `None` because no single member owns the multi-source aggregate, while `downcast_source_member_error::<E>(member_id)` delegates to `exhausted.downcast_member_source::<E>(member_id)`.
//!   Dependency: `NonEmptyDiscoverySourceFailures::downcast_member_source`.
//!   Outcome: `downcast_member_source::<E>()` returns `None` and `downcast_source_member_error::<E>(member_id)` returns `Some(&E)`.
//! - `BRANCH-DISCOVERY-ERROR-DOWNCAST-MISS`: Condition: `self` is a `FamilyRefusalDetail`, or `member_id` differs from the single-source member or is absent from `exhausted_sources`, or the underlying opaque source is not of concrete type `E`.
//!   Decision: cause-kind, `DiscoveryIdentifier`, or runtime `downcast_ref::<E>()` check yields `None`.
//!   Dependency: `DiscoverySourceFailure::downcast_member_source` and `NonEmptyDiscoverySourceFailures::downcast_member_source`.
//!   Outcome: returns `None`.
//!
//! Branches (`PartialEq::eq`, `Display::fmt`, and `std::error::Error::source` on `DiscoveryError`):
//! - `BRANCH-DISCOVERY-ERROR-OUTER-EQUALITY@v2`: Condition: two `DiscoveryError` instances are compared via `PartialEq::eq`.
//!   Decision: dereferences `self.repr` and `other.repr` (`Box<DiscoveryErrorRepr>`) to compare `(disposition, cause_kind, member)`, delegating to outer `DiscoverySourceFailure` equality on `OpaqueMemberSource` (ignoring opaque source payloads), comparing `DiscoveryRefusalDetail` values (including narrowed `ObservedSettlementOutcome` on `ReplayedFailure`) on `FamilyRefusalDetail`, comparing `NonEmptyDiscoverySourceFailures` maps on `ExhaustedNonAuthoritativeSources`, and returning `false` across differing cause kinds.
//!   Dependency: `DiscoverySourceFailure` `PartialEq`, `DiscoveryRefusalDetail` `PartialEq`, and `NonEmptyDiscoverySourceFailures` `PartialEq`.
//!   Outcome: returns deterministic outer equality boolean satisfying `Eq`.
//! - `BRANCH-DISCOVERY-ERROR-DISPLAY-AND-STD-SOURCE@v2`: Condition: `DiscoveryError` is formatted via `Display::fmt` or traversed via `std::error::Error::source`.
//!   Decision: dereferences `self.repr` (`Box<DiscoveryErrorRepr>`) so `Display::fmt` writes canonical `disposition().name()`, `cause_kind().name()`, optional `member().map(DiscoveryIdentifier::name)`, and `detail` or `exhausted` with zero `Debug` output or raw secrets, and `std::error::Error::source` delegates to `failure.source()` on `OpaqueMemberSource`, `detail.inner_error_source()` on `FamilyRefusalDetail`, and `Some(exhausted.minimum_ordered_failure())` on `ExhaustedNonAuthoritativeSources`.
//!   Dependency: `DiscoveryDisposition::name`, `DiscoveryErrorCauseKind::name`, `DiscoveryIdentifier::name`, `DiscoverySourceFailure` `Error::source`, `DiscoveryRefusalDetail::inner_error_source`, and `NonEmptyDiscoverySourceFailures::minimum_ordered_failure`.
//!   Outcome: renders secret-free identifier-based diagnostic text and exposes the underlying `&dyn std::error::Error` source chain.

mod identifiers;
mod interface;
#[cfg(any(test, feature = "test-support"))]
mod mock;
mod refusal;
mod source_failures;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_discovery_error;
#[cfg(test)]
mod test_exhausted_and_error;
#[cfg(test)]
mod test_refusal_and_source;
#[cfg(test)]
mod test_source_failure;
#[cfg(test)]
mod test_wire_and_policy;

use std::error::Error;
use std::fmt::{Display, Formatter};

use crate::declaration::DiscoveryIdentifier;

use self::interface::DiscoveryErrorRepr;

pub use self::interface::{
    DiscoveryAggregationFailurePolicy, DiscoveryAggregationFailurePolicyAdmissionReturn,
    DiscoveryCandidateSourceFailureMap, DiscoveryDisposition, DiscoveryDispositionAdmissionReturn,
    DiscoveryError, DiscoveryErrorCauseKind, DiscoveryErrorCauseKindAdmissionReturn,
    DiscoveryErrorDomain, DiscoveryErrorDomainAdmissionReturn,
    DiscoveryErrorIdentifierAdmissionError, DiscoveryExhaustedSourcesErrorParams,
    DiscoveryMemberRefusalErrorParams, DiscoveryMemberSourceErrorParams,
    DiscoveryReceiptSlotFormMismatch, DiscoveryRefusalDetail, DiscoveryRefusalDetailErrorParams,
    DiscoveryRefusalKind, DiscoveryRefusalKindAdmissionReturn, DiscoverySourceAggregationError,
    DiscoverySourceFailure, DiscoverySourceFailureMap, NonEmptyDiscoverySourceFailures,
    NonEmptyDiscoverySourceFailuresConstructorParams, NonEmptyDiscoverySourceFailuresTryNewReturn,
    OpaqueDiscoveryMemberSource, ValidatedDiscoverySourceFailuresParams,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock::{
    DiscoveryErrorOverrides, DiscoveryExhaustedSourcesErrorParamsOverrides,
    DiscoveryMemberRefusalErrorParamsOverrides, DiscoveryMemberSourceErrorParamsOverrides,
    DiscoveryRefusalDetailErrorParamsOverrides, DiscoverySourceFailureOverrides,
    NonEmptyDiscoverySourceFailuresConstructorParamsOverrides,
    NonEmptyDiscoverySourceFailuresOverrides, SampleOpaqueDiscoveryMemberError,
    SampleOpaqueDiscoveryMemberErrorOverrides, ValidatedDiscoverySourceFailuresParamsOverrides,
    build_discovery_error, build_discovery_exhausted_sources_error_params,
    build_discovery_member_refusal_error_params, build_discovery_member_source_error_params,
    build_discovery_refusal_detail_error_params, build_discovery_source_failure,
    build_exhausted_discovery_error, build_non_empty_discovery_source_failures,
    build_non_empty_discovery_source_failures_constructor_params, build_refusal_discovery_error,
    build_sample_opaque_discovery_member_error, build_validated_discovery_source_failures_params,
};

impl DiscoveryError {
    /// Constructs a [`DiscoveryError`] carrying a uniquely owned opaque member error (`SW-02@v2`).
    #[must_use]
    pub fn from_member_source(params: DiscoveryMemberSourceErrorParams) -> Self {
        Self {
            repr: Box::new(DiscoveryErrorRepr::OpaqueMemberSource(
                DiscoverySourceFailure::from_member_source(params),
            )),
        }
    }

    /// Constructs a [`DiscoveryError`] carrying a closed family-level [`DiscoveryRefusalDetail`].
    #[must_use]
    pub fn from_refusal_detail(params: DiscoveryRefusalDetailErrorParams) -> Self {
        Self {
            repr: Box::new(DiscoveryErrorRepr::FamilyRefusalDetail {
                disposition: params.disposition,
                member: params.member,
                detail: params.detail,
            }),
        }
    }

    /// Constructs a [`DiscoveryError`] carrying a validated [`NonEmptyDiscoverySourceFailures`] aggregate when every configured non-authoritative source fails.
    #[must_use]
    pub fn from_exhausted_sources(params: DiscoveryExhaustedSourcesErrorParams) -> Self {
        Self {
            repr: Box::new(DiscoveryErrorRepr::ExhaustedNonAuthoritativeSources(
                params.exhausted,
            )),
        }
    }

    /// Returns this error's concrete-independent [`DiscoveryDisposition`].
    #[must_use]
    pub const fn disposition(&self) -> DiscoveryDisposition {
        match &*self.repr {
            DiscoveryErrorRepr::OpaqueMemberSource(failure) => failure.disposition(),
            DiscoveryErrorRepr::FamilyRefusalDetail { disposition, .. } => *disposition,
            DiscoveryErrorRepr::ExhaustedNonAuthoritativeSources(exhausted) => {
                exhausted.disposition()
            }
        }
    }

    /// Projects this error's [`DiscoveryAggregationFailurePolicy`].
    #[must_use]
    pub const fn aggregation_policy(&self) -> DiscoveryAggregationFailurePolicy {
        self.disposition().aggregation_policy()
    }

    /// Classifies this error's closed [`DiscoveryErrorCauseKind`] for structured instrumentation.
    #[must_use]
    pub const fn cause_kind(&self) -> DiscoveryErrorCauseKind {
        match &*self.repr {
            DiscoveryErrorRepr::OpaqueMemberSource(_) => {
                DiscoveryErrorCauseKind::OpaqueMemberSource
            }
            DiscoveryErrorRepr::FamilyRefusalDetail { .. } => {
                DiscoveryErrorCauseKind::FamilyRefusalDetail
            }
            DiscoveryErrorRepr::ExhaustedNonAuthoritativeSources(_) => {
                DiscoveryErrorCauseKind::ExhaustedNonAuthoritativeSources
            }
        }
    }

    /// Returns the single attributed [`DiscoveryIdentifier`], or `None` on stage-level refusals and multi-source aggregates.
    #[must_use]
    pub const fn member(&self) -> Option<DiscoveryIdentifier> {
        match &*self.repr {
            DiscoveryErrorRepr::OpaqueMemberSource(failure) => Some(failure.member()),
            DiscoveryErrorRepr::FamilyRefusalDetail { member, .. } => *member,
            DiscoveryErrorRepr::ExhaustedNonAuthoritativeSources(_) => None,
        }
    }

    /// Borrows the closed [`DiscoveryRefusalDetail`] on `FamilyRefusalDetail` causes.
    #[must_use]
    pub const fn refusal_detail(&self) -> Option<&DiscoveryRefusalDetail> {
        match &*self.repr {
            DiscoveryErrorRepr::FamilyRefusalDetail { detail, .. } => Some(detail),
            DiscoveryErrorRepr::OpaqueMemberSource(_)
            | DiscoveryErrorRepr::ExhaustedNonAuthoritativeSources(_) => None,
        }
    }

    /// Projects the closed [`DiscoveryRefusalKind`] discriminant on `FamilyRefusalDetail` causes.
    #[must_use]
    pub const fn refusal_kind(&self) -> Option<DiscoveryRefusalKind> {
        match &*self.repr {
            DiscoveryErrorRepr::FamilyRefusalDetail { detail, .. } => Some(detail.kind()),
            DiscoveryErrorRepr::OpaqueMemberSource(_)
            | DiscoveryErrorRepr::ExhaustedNonAuthoritativeSources(_) => None,
        }
    }

    /// Borrows the validated [`NonEmptyDiscoverySourceFailures`] set on `ExhaustedNonAuthoritativeSources` causes.
    #[must_use]
    pub const fn exhausted_sources(&self) -> Option<&NonEmptyDiscoverySourceFailures> {
        match &*self.repr {
            DiscoveryErrorRepr::ExhaustedNonAuthoritativeSources(exhausted) => Some(exhausted),
            DiscoveryErrorRepr::OpaqueMemberSource(_)
            | DiscoveryErrorRepr::FamilyRefusalDetail { .. } => None,
        }
    }

    /// Looks up the [`DiscoverySourceFailure`] for `member` on `OpaqueMemberSource` (iff matching) or `ExhaustedNonAuthoritativeSources`.
    #[must_use]
    pub fn source_failure(&self, member: DiscoveryIdentifier) -> Option<&DiscoverySourceFailure> {
        match &*self.repr {
            DiscoveryErrorRepr::OpaqueMemberSource(failure) => {
                if failure.member() == member {
                    Some(failure)
                } else {
                    None
                }
            }
            DiscoveryErrorRepr::FamilyRefusalDetail { .. } => None,
            DiscoveryErrorRepr::ExhaustedNonAuthoritativeSources(exhausted) => {
                exhausted.get(member)
            }
        }
    }

    /// Downcasts a single-source `OpaqueMemberSource` error directly to `&E`.
    #[must_use]
    pub fn downcast_member_source<E: Error + 'static>(&self) -> Option<&E> {
        match &*self.repr {
            DiscoveryErrorRepr::OpaqueMemberSource(failure) => {
                failure.downcast_member_source::<E>()
            }
            DiscoveryErrorRepr::FamilyRefusalDetail { .. }
            | DiscoveryErrorRepr::ExhaustedNonAuthoritativeSources(_) => None,
        }
    }

    /// Downcasts `member`'s opaque source error to `&E` across both single-source `OpaqueMemberSource` and multi-source `ExhaustedNonAuthoritativeSources` arms.
    #[must_use]
    pub fn downcast_source_member_error<E: Error + 'static>(
        &self,
        member: DiscoveryIdentifier,
    ) -> Option<&E> {
        match &*self.repr {
            DiscoveryErrorRepr::OpaqueMemberSource(failure) => {
                if failure.member() == member {
                    failure.downcast_member_source::<E>()
                } else {
                    None
                }
            }
            DiscoveryErrorRepr::FamilyRefusalDetail { .. } => None,
            DiscoveryErrorRepr::ExhaustedNonAuthoritativeSources(exhausted) => {
                exhausted.downcast_member_source::<E>(member)
            }
        }
    }
}

impl PartialEq for DiscoveryError {
    fn eq(&self, other: &Self) -> bool {
        match (&*self.repr, &*other.repr) {
            (
                DiscoveryErrorRepr::OpaqueMemberSource(left),
                DiscoveryErrorRepr::OpaqueMemberSource(right),
            ) => left == right,
            (
                DiscoveryErrorRepr::FamilyRefusalDetail {
                    disposition: left_disp,
                    member: left_member,
                    detail: left_detail,
                },
                DiscoveryErrorRepr::FamilyRefusalDetail {
                    disposition: right_disp,
                    member: right_member,
                    detail: right_detail,
                },
            ) => {
                left_disp == right_disp
                    && left_member == right_member
                    && left_detail == right_detail
            }
            (
                DiscoveryErrorRepr::ExhaustedNonAuthoritativeSources(left),
                DiscoveryErrorRepr::ExhaustedNonAuthoritativeSources(right),
            ) => left == right,
            (
                DiscoveryErrorRepr::OpaqueMemberSource(_),
                DiscoveryErrorRepr::FamilyRefusalDetail { .. }
                | DiscoveryErrorRepr::ExhaustedNonAuthoritativeSources(_),
            )
            | (
                DiscoveryErrorRepr::FamilyRefusalDetail { .. },
                DiscoveryErrorRepr::OpaqueMemberSource(_)
                | DiscoveryErrorRepr::ExhaustedNonAuthoritativeSources(_),
            )
            | (
                DiscoveryErrorRepr::ExhaustedNonAuthoritativeSources(_),
                DiscoveryErrorRepr::OpaqueMemberSource(_)
                | DiscoveryErrorRepr::FamilyRefusalDetail { .. },
            ) => false,
        }
    }
}

impl Eq for DiscoveryError {}

impl Display for DiscoveryError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        let disposition_name = self.disposition().name();
        let cause_name = self.cause_kind().name();
        match &*self.repr {
            DiscoveryErrorRepr::OpaqueMemberSource(failure) => write!(
                f,
                "discovery error (disposition {disposition_name}, cause {cause_name}, member {}): {failure}",
                failure.member().name()
            ),
            DiscoveryErrorRepr::FamilyRefusalDetail { member, detail, .. } => {
                if let Some(member_id) = member {
                    write!(
                        f,
                        "discovery error (disposition {disposition_name}, cause {cause_name}, member {}): {detail}",
                        member_id.name()
                    )
                } else {
                    write!(
                        f,
                        "discovery error (disposition {disposition_name}, cause {cause_name}): {detail}"
                    )
                }
            }
            DiscoveryErrorRepr::ExhaustedNonAuthoritativeSources(exhausted) => write!(
                f,
                "discovery error (disposition {disposition_name}, cause {cause_name}): {exhausted}"
            ),
        }
    }
}

impl Error for DiscoveryError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match &*self.repr {
            DiscoveryErrorRepr::OpaqueMemberSource(failure) => failure.source(),
            DiscoveryErrorRepr::FamilyRefusalDetail { detail, .. } => detail.inner_error_source(),
            DiscoveryErrorRepr::ExhaustedNonAuthoritativeSources(exhausted) => {
                Some(exhausted.minimum_ordered_failure())
            }
        }
    }
}
