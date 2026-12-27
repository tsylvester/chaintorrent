//! Thread-safe uniquely owned `SeederMapDiscoveryError` over [`crate::declaration`], [`chain_port::declaration`], [`chain_port::error`], [`clock_port::declaration`], [`clock_port::error`], [`discovery_port::declaration`], and [`discovery_port::error`].
//!
//! This folder owns the Layer-2 `seeder_map` member error for `adapter-discovery-seeder-map`, confining deployment-locator query refusals, settlement-tier floor refusals, malformed or non-deployment-scoped locator-hint refusals, call-deadline expiry, and inner `ChainError` and `ClockError` failures locally with zero vendor, RPC, transport-engine, or runtime handles while preserving inner `ChainError` and `ClockError` causes unchanged for typed reference downcasting.
//! Because `SEEDER_MAP_EFFECT_POSTURE` in [`crate::declaration`] is `DiscoveryEffectPosture::ReadOnlyNonIrreversible` over multi-use locator data products, `SeederMapDiscoveryError` carries zero single-use recovery wrappers and admits zero raw secret bytes.
//!
//! Requirements:
//! - `SW-02@v2`
//! - `XA-04@v4`
//!
//! Architectural surface and owned types (zero production `Default` implementations, zero `Arc` or `Rc`, zero raw secret bytes, and zero vendor, RPC, or runtime handles):
//! - Closed-set failure classification, safe-recovery, and locator-hint rejection identifiers (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, `Display` rendering `self.name()`), each declaring `ALL` in strictly ascending derived `Ord` order and total lowercase snake-case `const fn name(self) -> &'static str` with zero shared variant prefix or suffix:
//!   - `SeederMapDiscoveryErrorKind`: `DeploymentLocatorQuery` (`"deployment_locator_query"`), `SettlementTierFloor` (`"settlement_tier_floor"`), `MalformedLocatorHint` (`"malformed_locator_hint"`), `CallDeadlineExpired` (`"call_deadline_expired"`), `InnerChain` (`"inner_chain"`), and `InnerClock` (`"inner_clock"`).
//!   - `SeederMapDiscoveryRecoveryAction` (`XA-04@v4`): `InspectQueryAndDeclaration` (`"inspect_query_and_declaration"`), `AwaitMinimumSettlementTier` (`"await_minimum_settlement_tier"`), `RetryWithinDeadlineBudget` (`"retry_within_deadline_budget"`), `FollowChainQuorumGuidance` (`"follow_chain_quorum_guidance"`), and `InspectClockAuthorityScope` (`"inspect_clock_authority_scope"`), naming actionable recovery steps while structurally excluding any bypass of `2-of-3` quorum, settlement-tier floors, or deployment-scoped locator validation.
//!   - `SeederMapLocatorHintRejectReason`: `NonDeploymentScopedLocator` (`"non_deployment_scoped_locator"`), `UnsupportedEndpointKind` (`"unsupported_endpoint_kind"`), `InvalidLocatorEncoding` (`"invalid_locator_encoding"`), and `ExceedsCandidateLimit` (`"exceeds_candidate_limit"`), classifying malformed or non-deployment-scoped locator-hint refusals without carrying untrusted raw strings.
//! - Typed constructor-parameter structs for infallible `SeederMapDiscoveryError` construction (one parameter struct per producer, zero `Default` in production):
//!   - `DeploymentLocatorQueryRefusalParams` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `Hash`): `{ pub chain_operation: ChainOperation }` over [`chain_port::declaration`].
//!   - `SettlementTierFloorRefusalParams` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `Hash`): `{ pub chain_operation: ChainOperation }` over [`chain_port::declaration`].
//!   - `MalformedLocatorHintParams` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `Hash`): `{ pub reason: SeederMapLocatorHintRejectReason }`.
//!   - `CallDeadlineExpiredParams` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `Hash`): `{ pub clock_operation: ClockOperationKind, pub deadline_millis: u64 }` over [`clock_port::declaration`].
//!   - `InnerChainErrorParams` (`Debug`, `PartialEq`, `Eq`, `!Clone`): `{ pub chain_operation: ChainOperation, pub source: Box<ChainError> }` over [`chain_port::declaration`] and [`chain_port::error`].
//!   - `InnerClockErrorParams` (`Debug`, `PartialEq`, `Eq`, `!Clone`): `{ pub clock_operation: ClockOperationKind, pub source: ClockError }` over [`clock_port::declaration`] and [`clock_port::error`].
//! - Uniquely owned thread-safe member error `SeederMapDiscoveryError` (`Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`, `!Clone`, zero `Arc` or `Rc`):
//!   - Holds its private `SeederMapDiscoveryErrorRepr` behind `Box` indirection (`repr: Box<SeederMapDiscoveryErrorRepr>`) so `std::mem::size_of::<SeederMapDiscoveryError>() == std::mem::size_of::<usize>()` (`<= 128` bytes, keeping every `Result<_, SeederMapDiscoveryError>` within `clippy::result_large_err` bounds while preserving unique `!Clone` ownership).
//!   - Infallible producers (each an exhaustive mapping with zero runtime checks, `unwrap`, `expect`, or `panic!`): `deployment_locator_query_refusal(DeploymentLocatorQueryRefusalParams) -> Self`, `settlement_tier_floor_refusal(SettlementTierFloorRefusalParams) -> Self`, `malformed_locator_hint(MalformedLocatorHintParams) -> Self`, `call_deadline_expired(CallDeadlineExpiredParams) -> Self`, `from_chain_error(InnerChainErrorParams) -> Self`, and `from_clock_error(InnerClockErrorParams) -> Self`.
//!   - Inspection, disposition, policy, recovery, inner-cause, and family-lifting operations:
//!     - `const fn member(&self) -> DiscoveryIdentifier` (always `SEEDER_MAP_DISCOVERY_IDENTIFIER` from [`crate::declaration`] / [`discovery_port::declaration`]), `const fn kind(&self) -> SeederMapDiscoveryErrorKind`, `const fn disposition(&self) -> DiscoveryDisposition`, `const fn aggregation_policy(&self) -> DiscoveryAggregationFailurePolicy`, and `const fn recovery_action(&self) -> SeederMapDiscoveryRecoveryAction`.
//!     - `const fn chain_operation(&self) -> Option<ChainOperation>`, `const fn clock_operation(&self) -> Option<ClockOperationKind>`, `const fn locator_hint_reject_reason(&self) -> Option<SeederMapLocatorHintRejectReason>`, `const fn deadline_millis(&self) -> Option<u64>`, `fn chain_error(&self) -> Option<&ChainError>`, `fn clock_error(&self) -> Option<&ClockError>`, and consuming `fn into_discovery_error(self) -> DiscoveryError` delegating to `DiscoveryError::from_member_source` over [`discovery_port::error`].
//!   - Implements `PartialEq` and `Eq` structurally over the private representation (inheriting outer equality on carried `ChainError` and `ClockError` up to their opaque inner member-source boundaries), secret-free diagnostics-only `Display` rendering canonical `name()` spellings and inner `Display` text with zero `Debug` formatting, and `std::error::Error::source` exposing `&ChainError` or `&ClockError` unchanged for standard reference downcasting.
//! - Behind `#[cfg(any(test, feature = "test-support"))]`:
//!   - Standard `<Type>Overrides` (`Default`) and `build_<type>` builders for `DeploymentLocatorQueryRefusalParams`, `SettlementTierFloorRefusalParams`, `MalformedLocatorHintParams`, `CallDeadlineExpiredParams`, `InnerChainErrorParams`, `InnerClockErrorParams`, and `SeederMapDiscoveryError` (reusing `build_chain_error` from [`chain_port::error`] and `build_clock_error` from [`clock_port::error`]).
//!
//! Branches (canonical `Ord` / `ALL` ordering, `name`, and `Display::fmt` across `SeederMapDiscoveryErrorKind`, `SeederMapDiscoveryRecoveryAction`, and `SeederMapLocatorHintRejectReason`):
//! - `BRANCH-CLOSED-SET-ORDER`: Condition: closed-set members across `SeederMapDiscoveryErrorKind::ALL`, `SeederMapDiscoveryRecoveryAction::ALL`, and `SeederMapLocatorHintRejectReason::ALL` are compared under `PartialOrd`/`Ord` and inserted into `BTreeSet`.
//!   Decision: derived `Ord` orders every closed-set enum in strictly ascending declaration order matching its `ALL` slice with zero hand-written `Ord` implementation.
//!   Dependency: `Ord::cmp`.
//!   Outcome: every `ALL` slice is strictly ascending under `Ord` and collecting reversed `ALL` into `BTreeSet` reproduces `ALL`.
//! - `BRANCH-IDENTIFIER-SPELLING`: Condition: any closed variant of `SeederMapDiscoveryErrorKind`, `SeederMapDiscoveryRecoveryAction`, or `SeederMapLocatorHintRejectReason` is queried via `name(self)` or formatted via `Display::fmt`.
//!   Decision: exhaustive `match` maps each variant to its distinct static lowercase snake-case `&'static str` spelling, and `Display::fmt` writes `self.name()` directly with zero `Debug` formatting.
//!   Dependency: none (`Display::fmt` delegates to `<Identifier>::name` and `std::fmt::Formatter::write_str`).
//!   Outcome: returns or writes the variant's distinct canonical `&'static str` spelling.
//!
//! Branches (`SeederMapDiscoveryError::deployment_locator_query_refusal`, `settlement_tier_floor_refusal`, `malformed_locator_hint`, `call_deadline_expired`, `from_chain_error`, and `from_clock_error`):
//! - `BRANCH-CONSTRUCT-DEPLOYMENT-LOCATOR-QUERY-REFUSAL`: Condition: `SeederMapDiscoveryError::deployment_locator_query_refusal(params)` receives `DeploymentLocatorQueryRefusalParams { chain_operation }`.
//!   Decision: boxes `SeederMapDiscoveryErrorRepr::DeploymentLocatorQuery { chain_operation }` into `repr: Box<SeederMapDiscoveryErrorRepr>` with zero runtime checks.
//!   Dependency: `Box::new`.
//!   Outcome: returns pointer-sized `SeederMapDiscoveryError` with `kind() == SeederMapDiscoveryErrorKind::DeploymentLocatorQuery`, `member() == SEEDER_MAP_DISCOVERY_IDENTIFIER`, and `chain_operation() == Some(params.chain_operation)`.
//! - `BRANCH-CONSTRUCT-SETTLEMENT-TIER-FLOOR-REFUSAL`: Condition: `SeederMapDiscoveryError::settlement_tier_floor_refusal(params)` receives `SettlementTierFloorRefusalParams { chain_operation }`.
//!   Decision: boxes `SeederMapDiscoveryErrorRepr::SettlementTierFloor { chain_operation }` into `repr: Box<SeederMapDiscoveryErrorRepr>` with zero runtime checks.
//!   Dependency: `Box::new`.
//!   Outcome: returns pointer-sized `SeederMapDiscoveryError` with `kind() == SeederMapDiscoveryErrorKind::SettlementTierFloor`, `member() == SEEDER_MAP_DISCOVERY_IDENTIFIER`, and `chain_operation() == Some(params.chain_operation)`.
//! - `BRANCH-CONSTRUCT-MALFORMED-LOCATOR-HINT`: Condition: `SeederMapDiscoveryError::malformed_locator_hint(params)` receives `MalformedLocatorHintParams { reason }`.
//!   Decision: boxes `SeederMapDiscoveryErrorRepr::MalformedLocatorHint { reason }` into `repr: Box<SeederMapDiscoveryErrorRepr>` with zero runtime checks.
//!   Dependency: `Box::new`.
//!   Outcome: returns pointer-sized `SeederMapDiscoveryError` with `kind() == SeederMapDiscoveryErrorKind::MalformedLocatorHint`, `member() == SEEDER_MAP_DISCOVERY_IDENTIFIER`, and `locator_hint_reject_reason() == Some(params.reason)`.
//! - `BRANCH-CONSTRUCT-CALL-DEADLINE-EXPIRED`: Condition: `SeederMapDiscoveryError::call_deadline_expired(params)` receives `CallDeadlineExpiredParams { clock_operation, deadline_millis }`.
//!   Decision: boxes `SeederMapDiscoveryErrorRepr::CallDeadlineExpired { clock_operation, deadline_millis }` into `repr: Box<SeederMapDiscoveryErrorRepr>` with zero runtime checks.
//!   Dependency: `Box::new`.
//!   Outcome: returns pointer-sized `SeederMapDiscoveryError` with `kind() == SeederMapDiscoveryErrorKind::CallDeadlineExpired`, `clock_operation() == Some(params.clock_operation)`, and `deadline_millis() == Some(params.deadline_millis)`.
//! - `BRANCH-CONSTRUCT-FROM-CHAIN-ERROR`: Condition: `SeederMapDiscoveryError::from_chain_error(params)` receives `InnerChainErrorParams { chain_operation, source }`.
//!   Decision: boxes `SeederMapDiscoveryErrorRepr::InnerChain { chain_operation, source }` preserving the inner `ChainError` from [`chain_port::error`] unchanged with zero lossy conversion.
//!   Dependency: `Box::new`.
//!   Outcome: returns pointer-sized `SeederMapDiscoveryError` with `kind() == SeederMapDiscoveryErrorKind::InnerChain`, `chain_operation() == Some(params.chain_operation)`, and `chain_error()` borrowing the carried `ChainError`.
//! - `BRANCH-CONSTRUCT-FROM-CLOCK-ERROR`: Condition: `SeederMapDiscoveryError::from_clock_error(params)` receives `InnerClockErrorParams { clock_operation, source }`.
//!   Decision: boxes `SeederMapDiscoveryErrorRepr::InnerClock { clock_operation, source }` preserving the inner `ClockError` from [`clock_port::error`] unchanged with zero lossy conversion.
//!   Dependency: `Box::new`.
//!   Outcome: returns pointer-sized `SeederMapDiscoveryError` with `kind() == SeederMapDiscoveryErrorKind::InnerClock`, `clock_operation() == Some(params.clock_operation)`, and `clock_error()` borrowing the carried `ClockError`.
//!
//! Branches (`SeederMapDiscoveryError::member`, `kind`, `disposition`, `aggregation_policy`, and `recovery_action`):
//! - `BRANCH-DISPOSITION-LOCAL-VALUE-REFUSAL`: Condition: `self` holds `DeploymentLocatorQuery`, `SettlementTierFloor`, or `MalformedLocatorHint`.
//!   Decision: exhaustive `match` classifies local query, settlement-tier floor, and locator-hint refusals as `DiscoveryDisposition::ValueRefusal` and projects `aggregation_policy()` to `DiscoveryAggregationFailurePolicy::IsolateNonAuthoritativeSource` (`SW-02@v2`).
//!   Dependency: `DiscoveryDisposition::aggregation_policy` from [`discovery_port::error`].
//!   Outcome: returns `DiscoveryDisposition::ValueRefusal` and `DiscoveryAggregationFailurePolicy::IsolateNonAuthoritativeSource`.
//! - `BRANCH-DISPOSITION-CALL-DEADLINE-PRE-EFFECT`: Condition: `self` holds `CallDeadlineExpired`.
//!   Decision: exhaustive `match` classifies operational call-deadline expiry on read-only `seeder_map` queries as `DiscoveryDisposition::PreEffectFailure` and projects `aggregation_policy()` to `DiscoveryAggregationFailurePolicy::IsolateNonAuthoritativeSource` (`SW-02@v2`).
//!   Dependency: `DiscoveryDisposition::aggregation_policy` from [`discovery_port::error`].
//!   Outcome: returns `DiscoveryDisposition::PreEffectFailure` and `DiscoveryAggregationFailurePolicy::IsolateNonAuthoritativeSource`.
//! - `BRANCH-DISPOSITION-INNER-CHAIN-MAPPED`: Condition: `self` holds `InnerChain { source, .. }`.
//!   Decision: exhaustive `match` over `source.disposition()` maps `ChainDisposition::ValueRefusal` to `DiscoveryDisposition::ValueRefusal`, `ChainDisposition::PreEffectFailure` to `DiscoveryDisposition::PreEffectFailure`, `ChainDisposition::SettledPostEffectFailure` to `DiscoveryDisposition::SettledPostEffectFailure`, and `ChainDisposition::AmbiguousInFlightFailure` to `DiscoveryDisposition::AmbiguousInFlightFailure` so post-effect or ambiguous inner chain failures are never masked as isolatable pre-effect refusals, then delegates `aggregation_policy()` to `DiscoveryDisposition::aggregation_policy`.
//!   Dependency: `ChainError::disposition` from [`chain_port::error`] and `DiscoveryDisposition::aggregation_policy` from [`discovery_port::error`].
//!   Outcome: returns the matching `DiscoveryDisposition` and its projected `DiscoveryAggregationFailurePolicy`.
//! - `BRANCH-DISPOSITION-INNER-CLOCK-MAPPED`: Condition: `self` holds `InnerClock { source, .. }`.
//!   Decision: exhaustive `match` over `source.disposition()` maps `ClockDisposition::ValueRefusal` to `DiscoveryDisposition::ValueRefusal`, `ClockDisposition::PreEffectFailure` to `DiscoveryDisposition::PreEffectFailure`, `ClockDisposition::SettledPostEffectFailure` to `DiscoveryDisposition::SettledPostEffectFailure`, and `ClockDisposition::AmbiguousInFlightFailure` to `DiscoveryDisposition::AmbiguousInFlightFailure`, then delegates `aggregation_policy()` to `DiscoveryDisposition::aggregation_policy`.
//!   Dependency: `ClockError::disposition` from [`clock_port::error`] and `DiscoveryDisposition::aggregation_policy` from [`discovery_port::error`].
//!   Outcome: returns the matching `DiscoveryDisposition` and its projected `DiscoveryAggregationFailurePolicy`.
//! - `BRANCH-RECOVERY-ACTION-PROJECTION`: Condition: `SeederMapDiscoveryError::recovery_action(&self)` is queried for any variant (`XA-04@v4`).
//!   Decision: exhaustive `match` maps `DeploymentLocatorQuery` and `MalformedLocatorHint` to `InspectQueryAndDeclaration`, `SettlementTierFloor` to `AwaitMinimumSettlementTier`, `CallDeadlineExpired` to `RetryWithinDeadlineBudget`, `InnerChain` to `FollowChainQuorumGuidance`, and `InnerClock { source, .. }` to `InspectClockAuthorityScope` on `ClockDisposition::ValueRefusal` or `RetryWithinDeadlineBudget` on `PreEffectFailure`, `SettledPostEffectFailure`, and `AmbiguousInFlightFailure`.
//!   Dependency: `ClockError::disposition` from [`clock_port::error`].
//!   Outcome: returns the variant's safe `SeederMapDiscoveryRecoveryAction` without suggesting insecure bypasses.
//!
//! Branches (`SeederMapDiscoveryError::chain_operation`, `clock_operation`, `locator_hint_reject_reason`, `deadline_millis`, `chain_error`, and `clock_error`):
//! - `BRANCH-INSPECT-CONTEXT-AND-INNER-CAUSE-PRESENT`: Condition: an accessor queries a field present on the active `SeederMapDiscoveryErrorRepr` variant (`chain_operation` on `DeploymentLocatorQuery`/`SettlementTierFloor`/`InnerChain`; `clock_operation` on `CallDeadlineExpired`/`InnerClock`; `locator_hint_reject_reason` on `MalformedLocatorHint`; `deadline_millis` on `CallDeadlineExpired`; `chain_error` on `InnerChain`; `clock_error` on `InnerClock`).
//!   Decision: exhaustive `match` extracts the copied context identifier/value or borrows the unchanged inner `&ChainError` or `&ClockError` in place.
//!   Dependency: none.
//!   Outcome: returns `Some(...)` carrying the exact context identifier, deadline, or unchanged inner family error reference.
//! - `BRANCH-INSPECT-CONTEXT-AND-INNER-CAUSE-ABSENT`: Condition: an accessor queries a context field or inner-cause reference absent from the active `SeederMapDiscoveryErrorRepr` variant.
//!   Decision: exhaustive `match` confirms the queried field does not belong to the active variant.
//!   Dependency: none.
//!   Outcome: returns `None`.
//!
//! Branches (`SeederMapDiscoveryError::into_discovery_error`):
//! - `BRANCH-INTO-DISCOVERY-ERROR`: Condition: `self.into_discovery_error()` lifts any `SeederMapDiscoveryError` into the family error `DiscoveryError` from [`discovery_port::error`].
//!   Decision: computes `disposition = self.disposition()`, boxes `self` unchanged into `DiscoveryMemberSourceErrorParams { disposition, member: SEEDER_MAP_DISCOVERY_IDENTIFIER, source: Box::new(self) }`, and delegates to `DiscoveryError::from_member_source`.
//!   Dependency: `SeederMapDiscoveryError::disposition`, `SEEDER_MAP_DISCOVERY_IDENTIFIER` from [`crate::declaration`], `Box::new`, and `DiscoveryError::from_member_source` from [`discovery_port::error`].
//!   Outcome: returns `DiscoveryError` attributed to `DiscoveryIdentifier::SeederMap` with `disposition() == self.disposition()`, whose `downcast_member_source::<SeederMapDiscoveryError>()` recovers `&SeederMapDiscoveryError` unchanged and whose `std::error::Error::source()` chain reaches any inner `ChainError` or `ClockError` unchanged.
//!
//! Branches (`PartialEq::eq`, `Display::fmt`, and `std::error::Error::source` on `SeederMapDiscoveryError`):
//! - `BRANCH-ERROR-EQUALITY`: Condition: two `SeederMapDiscoveryError` values are compared via `PartialEq::eq`.
//!   Decision: compares the boxed `SeederMapDiscoveryErrorRepr` variants structurally, delegating `InnerChain` source comparison to `ChainError::eq` and `InnerClock` source comparison to `ClockError::eq` (each comparing outer fields up to its opaque member-source boundary).
//!   Dependency: `ChainError::eq` from [`chain_port::error`] and `ClockError::eq` from [`clock_port::error`].
//!   Outcome: returns `true` when variant, context fields, and inner outer-error equality match, and `false` otherwise.
//! - `BRANCH-ERROR-DISPLAY`: Condition: `SeederMapDiscoveryError` is formatted via `Display::fmt` (`XA-04@v4`).
//!   Decision: exhaustive `match` writes secret-free canonical diagnostics rendering `SEEDER_MAP_DISCOVERY_IDENTIFIER.name()`, `self.kind().name()`, `self.disposition().name()`, `self.recovery_action().name()`, variant-carried `chain_operation.name()` / `clock_operation.name()` / `reason.name()` / `deadline_millis`, and inner `ChainError` or `ClockError` `Display` text with zero `Debug` formatting and zero raw secret bytes.
//!   Dependency: `DiscoveryIdentifier::name`, `DiscoveryDisposition::name`, `ChainOperation::name`, `ClockOperationKind::name`, `SeederMapDiscoveryErrorKind::name`, `SeederMapDiscoveryRecoveryAction::name`, `SeederMapLocatorHintRejectReason::name`, inner `Display::fmt`, and `std::fmt::Formatter::write_fmt`.
//!   Outcome: writes the secret-free canonical failure and recovery summary and returns `std::fmt::Result`.
//! - `BRANCH-ERROR-SOURCE-INNER-CHAIN`: Condition: `std::error::Error::source(&self)` is called on `InnerChain { source, .. }`.
//!   Decision: borrows the boxed `ChainError` as `&(dyn std::error::Error + 'static)` without lossy conversion.
//!   Dependency: `AsRef::as_ref`.
//!   Outcome: returns `Some(source)` downcastable via `downcast_ref::<ChainError>()` to the unchanged inner `ChainError`.
//! - `BRANCH-ERROR-SOURCE-INNER-CLOCK`: Condition: `std::error::Error::source(&self)` is called on `InnerClock { source, .. }`.
//!   Decision: borrows the carried `ClockError` as `&(dyn std::error::Error + 'static)` without lossy conversion.
//!   Dependency: none.
//!   Outcome: returns `Some(source)` downcastable via `downcast_ref::<ClockError>()` to the unchanged inner `ClockError`.
//! - `BRANCH-ERROR-SOURCE-LOCAL-NONE`: Condition: `std::error::Error::source(&self)` is called on `DeploymentLocatorQuery`, `SettlementTierFloor`, `MalformedLocatorHint`, or `CallDeadlineExpired`.
//!   Decision: reports no inner `std::error::Error` underlies a local `seeder_map` refusal or deadline expiry.
//!   Dependency: none.
//!   Outcome: returns `None`.

mod identifiers;
mod interface;
#[cfg(any(test, feature = "test-support"))]
mod mock;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_display_and_lift;
#[cfg(test)]
mod test_dispositions;

use std::error::Error;
use std::fmt::{Display, Formatter};

use chain_port::declaration::ChainOperation;
use chain_port::error::{ChainDisposition, ChainError};
use clock_port::declaration::ClockOperationKind;
use clock_port::error::{ClockDisposition, ClockError};
use discovery_port::declaration::DiscoveryIdentifier;
use discovery_port::error::{
    DiscoveryAggregationFailurePolicy, DiscoveryDisposition, DiscoveryError,
    DiscoveryMemberSourceErrorParams,
};

use crate::declaration::SEEDER_MAP_DISCOVERY_IDENTIFIER;

use self::interface::SeederMapDiscoveryErrorRepr;

pub use self::interface::{
    CallDeadlineExpiredParams, DeploymentLocatorQueryRefusalParams, InnerChainErrorParams,
    InnerClockErrorParams, MalformedLocatorHintParams, SeederMapDiscoveryError,
    SeederMapDiscoveryErrorKind, SeederMapDiscoveryRecoveryAction,
    SeederMapLocatorHintRejectReason, SettlementTierFloorRefusalParams,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock::{
    CallDeadlineExpiredParamsOverrides, DeploymentLocatorQueryRefusalParamsOverrides,
    InnerChainErrorParamsOverrides, InnerClockErrorParamsOverrides,
    MalformedLocatorHintParamsOverrides, SeederMapDiscoveryErrorOverrides,
    SettlementTierFloorRefusalParamsOverrides, build_call_deadline_expired_params,
    build_deployment_locator_query_refusal_params, build_inner_chain_error_params,
    build_inner_clock_error_params, build_malformed_locator_hint_params,
    build_seeder_map_discovery_error, build_settlement_tier_floor_refusal_params,
};

const fn map_chain_disposition(disposition: ChainDisposition) -> DiscoveryDisposition {
    match disposition {
        ChainDisposition::ValueRefusal => DiscoveryDisposition::ValueRefusal,
        ChainDisposition::PreEffectFailure => DiscoveryDisposition::PreEffectFailure,
        ChainDisposition::SettledPostEffectFailure => {
            DiscoveryDisposition::SettledPostEffectFailure
        }
        ChainDisposition::AmbiguousInFlightFailure => {
            DiscoveryDisposition::AmbiguousInFlightFailure
        }
    }
}

const fn map_clock_disposition(disposition: ClockDisposition) -> DiscoveryDisposition {
    match disposition {
        ClockDisposition::ValueRefusal => DiscoveryDisposition::ValueRefusal,
        ClockDisposition::PreEffectFailure => DiscoveryDisposition::PreEffectFailure,
        ClockDisposition::SettledPostEffectFailure => {
            DiscoveryDisposition::SettledPostEffectFailure
        }
        ClockDisposition::AmbiguousInFlightFailure => {
            DiscoveryDisposition::AmbiguousInFlightFailure
        }
    }
}

impl SeederMapDiscoveryError {
    /// Constructs a local deployment-locator query refusal (`SW-02@v2`).
    #[must_use]
    pub fn deployment_locator_query_refusal(params: DeploymentLocatorQueryRefusalParams) -> Self {
        Self {
            repr: Box::new(SeederMapDiscoveryErrorRepr::DeploymentLocatorQuery {
                chain_operation: params.chain_operation,
            }),
        }
    }

    /// Constructs a local minimum settlement-tier floor refusal (`SW-02@v2`, `XA-04@v4`).
    #[must_use]
    pub fn settlement_tier_floor_refusal(params: SettlementTierFloorRefusalParams) -> Self {
        Self {
            repr: Box::new(SeederMapDiscoveryErrorRepr::SettlementTierFloor {
                chain_operation: params.chain_operation,
            }),
        }
    }

    /// Constructs a local malformed or non-deployment-scoped locator-hint refusal (`SW-02@v2`).
    #[must_use]
    pub fn malformed_locator_hint(params: MalformedLocatorHintParams) -> Self {
        Self {
            repr: Box::new(SeederMapDiscoveryErrorRepr::MalformedLocatorHint {
                reason: params.reason,
            }),
        }
    }

    /// Constructs an operational read-only call-deadline expiry error (`SW-02@v2`, `XA-04@v4`).
    #[must_use]
    pub fn call_deadline_expired(params: CallDeadlineExpiredParams) -> Self {
        Self {
            repr: Box::new(SeederMapDiscoveryErrorRepr::CallDeadlineExpired {
                clock_operation: params.clock_operation,
                deadline_millis: params.deadline_millis,
            }),
        }
    }

    /// Wraps an inner [`ChainError`] from [`chain_port::error`] unchanged (`SW-02@v2`, `XA-04@v4`).
    #[must_use]
    pub fn from_chain_error(params: InnerChainErrorParams) -> Self {
        Self {
            repr: Box::new(SeederMapDiscoveryErrorRepr::InnerChain {
                chain_operation: params.chain_operation,
                source: params.source,
            }),
        }
    }

    /// Wraps an inner [`ClockError`] from [`clock_port::error`] unchanged (`SW-02@v2`, `XA-04@v4`).
    #[must_use]
    pub fn from_clock_error(params: InnerClockErrorParams) -> Self {
        Self {
            repr: Box::new(SeederMapDiscoveryErrorRepr::InnerClock {
                clock_operation: params.clock_operation,
                source: params.source,
            }),
        }
    }

    /// Returns the fixed [`SEEDER_MAP_DISCOVERY_IDENTIFIER`] (`DiscoveryIdentifier::SeederMap`).
    #[must_use]
    pub const fn member(&self) -> DiscoveryIdentifier {
        SEEDER_MAP_DISCOVERY_IDENTIFIER
    }

    /// Classifies this error into its closed [`SeederMapDiscoveryErrorKind`].
    #[must_use]
    pub const fn kind(&self) -> SeederMapDiscoveryErrorKind {
        match &*self.repr {
            SeederMapDiscoveryErrorRepr::DeploymentLocatorQuery { .. } => {
                SeederMapDiscoveryErrorKind::DeploymentLocatorQuery
            }
            SeederMapDiscoveryErrorRepr::SettlementTierFloor { .. } => {
                SeederMapDiscoveryErrorKind::SettlementTierFloor
            }
            SeederMapDiscoveryErrorRepr::MalformedLocatorHint { .. } => {
                SeederMapDiscoveryErrorKind::MalformedLocatorHint
            }
            SeederMapDiscoveryErrorRepr::CallDeadlineExpired { .. } => {
                SeederMapDiscoveryErrorKind::CallDeadlineExpired
            }
            SeederMapDiscoveryErrorRepr::InnerChain { .. } => {
                SeederMapDiscoveryErrorKind::InnerChain
            }
            SeederMapDiscoveryErrorRepr::InnerClock { .. } => {
                SeederMapDiscoveryErrorKind::InnerClock
            }
        }
    }

    /// Projects this error's concrete-independent [`DiscoveryDisposition`] (`SW-02@v2`).
    #[must_use]
    pub const fn disposition(&self) -> DiscoveryDisposition {
        match &*self.repr {
            SeederMapDiscoveryErrorRepr::DeploymentLocatorQuery { .. }
            | SeederMapDiscoveryErrorRepr::SettlementTierFloor { .. }
            | SeederMapDiscoveryErrorRepr::MalformedLocatorHint { .. } => {
                DiscoveryDisposition::ValueRefusal
            }
            SeederMapDiscoveryErrorRepr::CallDeadlineExpired { .. } => {
                DiscoveryDisposition::PreEffectFailure
            }
            SeederMapDiscoveryErrorRepr::InnerChain { source, .. } => {
                map_chain_disposition(source.disposition())
            }
            SeederMapDiscoveryErrorRepr::InnerClock { source, .. } => {
                map_clock_disposition(source.disposition())
            }
        }
    }

    /// Projects this error's [`DiscoveryAggregationFailurePolicy`] (`SW-02@v2`).
    #[must_use]
    pub const fn aggregation_policy(&self) -> DiscoveryAggregationFailurePolicy {
        self.disposition().aggregation_policy()
    }

    /// Projects this error's safe [`SeederMapDiscoveryRecoveryAction`] (`XA-04@v4`).
    #[must_use]
    pub const fn recovery_action(&self) -> SeederMapDiscoveryRecoveryAction {
        match &*self.repr {
            SeederMapDiscoveryErrorRepr::DeploymentLocatorQuery { .. }
            | SeederMapDiscoveryErrorRepr::MalformedLocatorHint { .. } => {
                SeederMapDiscoveryRecoveryAction::InspectQueryAndDeclaration
            }
            SeederMapDiscoveryErrorRepr::SettlementTierFloor { .. } => {
                SeederMapDiscoveryRecoveryAction::AwaitMinimumSettlementTier
            }
            SeederMapDiscoveryErrorRepr::CallDeadlineExpired { .. } => {
                SeederMapDiscoveryRecoveryAction::RetryWithinDeadlineBudget
            }
            SeederMapDiscoveryErrorRepr::InnerChain { .. } => {
                SeederMapDiscoveryRecoveryAction::FollowChainQuorumGuidance
            }
            SeederMapDiscoveryErrorRepr::InnerClock { source, .. } => match source.disposition() {
                ClockDisposition::ValueRefusal => {
                    SeederMapDiscoveryRecoveryAction::InspectClockAuthorityScope
                }
                ClockDisposition::PreEffectFailure
                | ClockDisposition::SettledPostEffectFailure
                | ClockDisposition::AmbiguousInFlightFailure => {
                    SeederMapDiscoveryRecoveryAction::RetryWithinDeadlineBudget
                }
            },
        }
    }

    /// Returns the associated [`ChainOperation`] when present on chain-related variants.
    #[must_use]
    pub const fn chain_operation(&self) -> Option<ChainOperation> {
        match &*self.repr {
            SeederMapDiscoveryErrorRepr::DeploymentLocatorQuery { chain_operation }
            | SeederMapDiscoveryErrorRepr::SettlementTierFloor { chain_operation }
            | SeederMapDiscoveryErrorRepr::InnerChain {
                chain_operation, ..
            } => Some(*chain_operation),
            SeederMapDiscoveryErrorRepr::MalformedLocatorHint { .. }
            | SeederMapDiscoveryErrorRepr::CallDeadlineExpired { .. }
            | SeederMapDiscoveryErrorRepr::InnerClock { .. } => None,
        }
    }

    /// Returns the associated [`ClockOperationKind`] when present on clock-related variants.
    #[must_use]
    pub const fn clock_operation(&self) -> Option<ClockOperationKind> {
        match &*self.repr {
            SeederMapDiscoveryErrorRepr::CallDeadlineExpired {
                clock_operation, ..
            }
            | SeederMapDiscoveryErrorRepr::InnerClock {
                clock_operation, ..
            } => Some(*clock_operation),
            SeederMapDiscoveryErrorRepr::DeploymentLocatorQuery { .. }
            | SeederMapDiscoveryErrorRepr::SettlementTierFloor { .. }
            | SeederMapDiscoveryErrorRepr::MalformedLocatorHint { .. }
            | SeederMapDiscoveryErrorRepr::InnerChain { .. } => None,
        }
    }

    /// Returns the closed [`SeederMapLocatorHintRejectReason`] on `MalformedLocatorHint` errors.
    #[must_use]
    pub const fn locator_hint_reject_reason(&self) -> Option<SeederMapLocatorHintRejectReason> {
        match &*self.repr {
            SeederMapDiscoveryErrorRepr::MalformedLocatorHint { reason } => Some(*reason),
            SeederMapDiscoveryErrorRepr::DeploymentLocatorQuery { .. }
            | SeederMapDiscoveryErrorRepr::SettlementTierFloor { .. }
            | SeederMapDiscoveryErrorRepr::CallDeadlineExpired { .. }
            | SeederMapDiscoveryErrorRepr::InnerChain { .. }
            | SeederMapDiscoveryErrorRepr::InnerClock { .. } => None,
        }
    }

    /// Returns the elapsed call deadline in milliseconds on `CallDeadlineExpired` errors.
    #[must_use]
    pub const fn deadline_millis(&self) -> Option<u64> {
        match &*self.repr {
            SeederMapDiscoveryErrorRepr::CallDeadlineExpired {
                deadline_millis, ..
            } => Some(*deadline_millis),
            SeederMapDiscoveryErrorRepr::DeploymentLocatorQuery { .. }
            | SeederMapDiscoveryErrorRepr::SettlementTierFloor { .. }
            | SeederMapDiscoveryErrorRepr::MalformedLocatorHint { .. }
            | SeederMapDiscoveryErrorRepr::InnerChain { .. }
            | SeederMapDiscoveryErrorRepr::InnerClock { .. } => None,
        }
    }

    /// Borrows the unchanged inner [`ChainError`] on `InnerChain` errors.
    #[must_use]
    pub fn chain_error(&self) -> Option<&ChainError> {
        match &*self.repr {
            SeederMapDiscoveryErrorRepr::InnerChain { source, .. } => Some(source.as_ref()),
            SeederMapDiscoveryErrorRepr::DeploymentLocatorQuery { .. }
            | SeederMapDiscoveryErrorRepr::SettlementTierFloor { .. }
            | SeederMapDiscoveryErrorRepr::MalformedLocatorHint { .. }
            | SeederMapDiscoveryErrorRepr::CallDeadlineExpired { .. }
            | SeederMapDiscoveryErrorRepr::InnerClock { .. } => None,
        }
    }

    /// Borrows the unchanged inner [`ClockError`] on `InnerClock` errors.
    #[must_use]
    pub fn clock_error(&self) -> Option<&ClockError> {
        match &*self.repr {
            SeederMapDiscoveryErrorRepr::InnerClock { source, .. } => Some(source),
            SeederMapDiscoveryErrorRepr::DeploymentLocatorQuery { .. }
            | SeederMapDiscoveryErrorRepr::SettlementTierFloor { .. }
            | SeederMapDiscoveryErrorRepr::MalformedLocatorHint { .. }
            | SeederMapDiscoveryErrorRepr::CallDeadlineExpired { .. }
            | SeederMapDiscoveryErrorRepr::InnerChain { .. } => None,
        }
    }

    /// Lifts this member error into [`DiscoveryError`] attributed to [`SEEDER_MAP_DISCOVERY_IDENTIFIER`] (`SW-02@v2`, `XA-04@v4`).
    ///
    /// # Examples
    ///
    /// ```
    /// // Covers: SW-02@v2, XA-04@v4, BRANCH-CONSTRUCT-SETTLEMENT-TIER-FLOOR-REFUSAL, BRANCH-DISPOSITION-LOCAL-VALUE-REFUSAL, BRANCH-RECOVERY-ACTION-PROJECTION, BRANCH-INTO-DISCOVERY-ERROR
    /// // Contract: settlement_tier_floor_refusal classifies as ValueRefusal with AwaitMinimumSettlementTier recovery and lifts into DiscoveryError attributed to SeederMap.
    /// // Arrange: SettlementTierFloorRefusalParams for ChainOperation::ReadDeploymentAndLocators and expected outer DiscoveryError and SeederMapDiscoveryError.
    /// // Act: construct SeederMapDiscoveryError and lift via into_discovery_error().
    /// // Assert: whole DiscoveryError equals expected outer error (SeederMap, ValueRefusal, IsolateNonAuthoritativeSource) and downcasts to whole expected SeederMapDiscoveryError with AwaitMinimumSettlementTier recovery.
    /// use adapter_discovery_seeder_map::error::{
    ///     SeederMapDiscoveryError, SeederMapDiscoveryRecoveryAction,
    ///     SettlementTierFloorRefusalParams,
    /// };
    /// use chain_port::declaration::ChainOperation;
    /// use discovery_port::declaration::DiscoveryIdentifier;
    /// use discovery_port::error::{
    ///     DiscoveryAggregationFailurePolicy, DiscoveryDisposition, DiscoveryError,
    ///     DiscoveryMemberSourceErrorParams,
    /// };
    ///
    /// // Arrange
    /// let params = SettlementTierFloorRefusalParams {
    ///     chain_operation: ChainOperation::ReadDeploymentAndLocators,
    /// };
    /// let member_error = SeederMapDiscoveryError::settlement_tier_floor_refusal(params);
    /// let expected_member = SeederMapDiscoveryError::settlement_tier_floor_refusal(params);
    /// let expected_outer = DiscoveryError::from_member_source(DiscoveryMemberSourceErrorParams {
    ///     disposition: DiscoveryDisposition::ValueRefusal,
    ///     member: DiscoveryIdentifier::SeederMap,
    ///     source: Box::new(SeederMapDiscoveryError::settlement_tier_floor_refusal(params)),
    /// });
    ///
    /// // Act
    /// let discovery_error = member_error.into_discovery_error();
    /// let recovered = discovery_error
    ///     .downcast_member_source::<SeederMapDiscoveryError>()
    ///     .expect("DiscoveryError must downcast to SeederMapDiscoveryError");
    ///
    /// // Assert
    /// assert_eq!(discovery_error, expected_outer);
    /// assert_eq!(
    ///     discovery_error.aggregation_policy(),
    ///     DiscoveryAggregationFailurePolicy::IsolateNonAuthoritativeSource
    /// );
    /// assert_eq!(recovered, &expected_member);
    /// assert_eq!(
    ///     recovered.recovery_action(),
    ///     SeederMapDiscoveryRecoveryAction::AwaitMinimumSettlementTier
    /// );
    /// ```
    #[must_use]
    pub fn into_discovery_error(self) -> DiscoveryError {
        let disposition = self.disposition();
        DiscoveryError::from_member_source(DiscoveryMemberSourceErrorParams {
            disposition,
            member: SEEDER_MAP_DISCOVERY_IDENTIFIER,
            source: Box::new(self),
        })
    }
}

impl Display for SeederMapDiscoveryError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        let member = SEEDER_MAP_DISCOVERY_IDENTIFIER.name();
        let kind = self.kind().name();
        let disposition = self.disposition().name();
        let recovery = self.recovery_action().name();
        match &*self.repr {
            SeederMapDiscoveryErrorRepr::DeploymentLocatorQuery { chain_operation }
            | SeederMapDiscoveryErrorRepr::SettlementTierFloor { chain_operation } => write!(
                f,
                "discovery member {member} failed ({kind}, disposition={disposition}, recovery={recovery}, chain_operation={})",
                chain_operation.name()
            ),
            SeederMapDiscoveryErrorRepr::MalformedLocatorHint { reason } => write!(
                f,
                "discovery member {member} failed ({kind}, disposition={disposition}, recovery={recovery}, reason={})",
                reason.name()
            ),
            SeederMapDiscoveryErrorRepr::CallDeadlineExpired {
                clock_operation,
                deadline_millis,
            } => write!(
                f,
                "discovery member {member} failed ({kind}, disposition={disposition}, recovery={recovery}, clock_operation={}, deadline_millis={deadline_millis})",
                clock_operation.name()
            ),
            SeederMapDiscoveryErrorRepr::InnerChain {
                chain_operation,
                source,
            } => write!(
                f,
                "discovery member {member} failed ({kind}, disposition={disposition}, recovery={recovery}, chain_operation={}): {source}",
                chain_operation.name()
            ),
            SeederMapDiscoveryErrorRepr::InnerClock {
                clock_operation,
                source,
            } => write!(
                f,
                "discovery member {member} failed ({kind}, disposition={disposition}, recovery={recovery}, clock_operation={}): {source}",
                clock_operation.name()
            ),
        }
    }
}

impl Error for SeederMapDiscoveryError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match &*self.repr {
            SeederMapDiscoveryErrorRepr::InnerChain { source, .. } => Some(source.as_ref()),
            SeederMapDiscoveryErrorRepr::InnerClock { source, .. } => Some(source),
            SeederMapDiscoveryErrorRepr::DeploymentLocatorQuery { .. }
            | SeederMapDiscoveryErrorRepr::SettlementTierFloor { .. }
            | SeederMapDiscoveryErrorRepr::MalformedLocatorHint { .. }
            | SeederMapDiscoveryErrorRepr::CallDeadlineExpired { .. } => None,
        }
    }
}
