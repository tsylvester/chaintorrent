//! Cohesive `dyn`-compatible port-contract subject factory trait, [`FirewallSubstituteSubjectFactory`], and four-slot [`super::run_firewall_port_contract`] parameter, payload, report, and function-pointer types for [`super`].

use std::num::NonZeroU64;
use std::sync::Arc;

use boundary_wrappers::secret_wrapper::SecretWrapper;
use idempotency_store_port::call::IdempotencyStoreCallDeps;
use idempotency_store_port::declaration::{
    IdempotencyStoreDeclaration, IdempotencyStoreIdentifier, IdempotencyStorePlanParams,
};
use idempotency_store_port::port_substitute::{
    IdempotencyStoreSubstituteSubjectFactory, SharedIdempotencyStorePortContractClock,
};

use crate::call::{
    FirewallConsumerRegressionCase, FirewallProducerRegressionCase, FirewallRegisteredMember,
};
use crate::declaration::{FirewallIdentifier, FirewallMemberDeclaration};
use crate::reconcile::FirewallReconcileFingerprintContext;

use super::interface_identifiers_and_errors::{
    FirewallPortContractFuture, FirewallSubstituteState, PrepareFirewallContractSubjectFuture,
};

/// Control parameters for [`IFirewallPortContractSubjectFactory::prepare_firewall_contract_subject`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PrepareFirewallContractSubjectParams {
    /// Initial explicit service state governing `registered_member` (while `recovery_member` stays `Healthy`).
    pub initial_state: FirewallSubstituteState,
    /// Initial virtual-clock Unix timestamp in milliseconds (`>= MIN_ISSUED_AT_UNIX_MILLIS`).
    pub initial_unix_millis: u64,
}

/// Fieldless invocation payload for [`IFirewallPortContractSubjectFactory::prepare_firewall_contract_subject`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PrepareFirewallContractSubjectPayload;

/// Fresh isolated port-contract subject pairing fault-configured `registered_member`, `Healthy` `recovery_member`, shared `idempotency-store-port` collaborators, and lockstep virtual clock driver.
#[derive(Clone)]
pub struct PreparedFirewallContractSubject {
    /// Primary registered host firewall member configured in `initial_state`.
    pub registered_member: FirewallRegisteredMember,
    /// Companion `Healthy` host firewall member sharing the backing host-rule table and durable store for reconciliation and recovery checks.
    pub recovery_member: FirewallRegisteredMember,
    /// Shared durable idempotency-store collaborator map backing both members and `reconcile_firewall`.
    pub idempotency_store: IdempotencyStoreCallDeps,
    /// Registered durable idempotency-store adapter identifier.
    pub store_identifier: IdempotencyStoreIdentifier,
    /// Holder-scoped least-authority durable idempotency-store plan parameters.
    pub store_plan_params: IdempotencyStorePlanParams,
    /// Validated `KMAC256` fingerprinting context shared between the subject and reconciliation checks.
    pub fingerprint_context: FirewallReconcileFingerprintContext,
    /// Initial virtual-clock Unix timestamp in milliseconds.
    pub current_unix_millis: u64,
    /// Lockstep virtual clock driver advancing both durable store and host firewall clocks atomically.
    pub clock_driver: SharedIdempotencyStorePortContractClock,
}

/// Cohesive, dynamically dispatchable subject factory preparing isolated virtual-clock-driven subjects for [`super::run_firewall_port_contract`].
pub trait IFirewallPortContractSubjectFactory: Send + Sync {
    /// Prepares a fresh isolated [`PreparedFirewallContractSubject`] initialized in `params.initial_state` at `params.initial_unix_millis`.
    fn prepare_firewall_contract_subject<'a>(
        &'a self,
        params: PrepareFirewallContractSubjectParams,
        payload: PrepareFirewallContractSubjectPayload,
    ) -> PrepareFirewallContractSubjectFuture<'a>;
}

/// Shared dynamically dispatchable [`IFirewallPortContractSubjectFactory`] handle.
pub type SharedFirewallPortContractSubjectFactory = Arc<dyn IFirewallPortContractSubjectFactory>;

/// Fallible constructor parameters for [`FirewallSubstituteSubjectFactory::try_new`].
#[derive(Clone, PartialEq, Eq)]
pub struct FirewallSubstituteSubjectFactoryConstructorParams {
    /// Host firewall adapter member declaration shared across prepared substitute subjects.
    pub declaration: FirewallMemberDeclaration,
    /// Durable idempotency-store capability declaration backing isolated store substitutes.
    pub store_declaration: IdempotencyStoreDeclaration,
    /// Holder-scoped least-authority durable idempotency-store plan parameters.
    pub store_plan_params: IdempotencyStorePlanParams,
    /// Validated `KMAC256` fingerprinting context shared across prepared subjects.
    pub fingerprint_context: FirewallReconcileFingerprintContext,
    /// Non-zero `32`-byte `SecretFormDescriptor::WrappingKey` authenticating and encrypting store custody slots.
    pub store_wrapping_key: SecretWrapper,
    /// Default initial virtual-clock Unix timestamp in milliseconds (`>= MIN_ISSUED_AT_UNIX_MILLIS`).
    pub default_initial_unix_millis: u64,
}

/// Validated subject factory constructing isolated [`super::FirewallPortSubstitute`] and lockstep [`idempotency_store_port::port_substitute::IdempotencyStorePortSubstitute`] instances.
#[derive(Clone, PartialEq, Eq)]
pub struct FirewallSubstituteSubjectFactory {
    pub(super) declaration: FirewallMemberDeclaration,
    pub(super) store_declaration: IdempotencyStoreDeclaration,
    pub(super) store_plan_params: IdempotencyStorePlanParams,
    pub(super) fingerprint_context: FirewallReconcileFingerprintContext,
    pub(super) store_wrapping_key: SecretWrapper,
    pub(super) store_factory: IdempotencyStoreSubstituteSubjectFactory,
    pub(super) default_initial_unix_millis: NonZeroU64,
}

/// Collaborator dependency slot for [`super::run_firewall_port_contract`].
#[derive(Clone)]
pub struct FirewallPortContractDeps {
    /// Dynamically dispatchable subject factory constructing isolated subjects per contract check.
    pub subject_factory: SharedFirewallPortContractSubjectFactory,
}

/// Deterministic seed, sample-count, and starting-clock parameters for [`super::run_firewall_port_contract`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FirewallPortContractParams {
    /// Bounded seeded `proptest` sample count per accepted form (`1..=64`).
    pub samples_per_form: usize,
    /// Deterministic `32`-byte PRNG seed driving reproducible baseline sweeps.
    pub rng_seed: [u8; 32],
    /// Initial virtual-clock Unix timestamp in milliseconds (`>= MIN_ISSUED_AT_UNIX_MILLIS`).
    pub initial_unix_millis: u64,
}

/// Per-run payload carrying persisted producer and consumer regression cases for [`super::run_firewall_port_contract`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FirewallPortContractPayload {
    /// Persisted producer-contract regression cases replayed ahead of seeded sweeps.
    pub producer_regressions: Vec<FirewallProducerRegressionCase>,
    /// Persisted consumer-contract regression cases replayed ahead of seeded sweeps.
    pub consumer_regressions: Vec<FirewallConsumerRegressionCase>,
}

/// Summary report returned when all six [`super::FirewallPortContractCheck`] checks pass.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FirewallPortContractSuccessReturn {
    /// Verified host firewall adapter member identifier.
    pub identifier: FirewallIdentifier,
    /// Number of closed [`super::FirewallPortContractCheck`] checks verified (`6`).
    pub verified_check_count: u16,
    /// Total verified producer invocations across regression, fresh, and settled-resume checks.
    pub verified_producer_invocations: usize,
    /// Total verified consumer cases across accepted, refusal, boundary, and malformed-value checks.
    pub verified_consumer_cases: usize,
    /// Total stateful lifecycle, refusal, fencing, and reconciliation transitions verified.
    pub verified_stateful_transitions: u32,
}

/// Standalone four-slot function pointer signature implemented by [`super::run_firewall_port_contract`].
pub type RunFirewallPortContractFn = for<'a> fn(
    &'a FirewallPortContractDeps,
    FirewallPortContractParams,
    FirewallPortContractPayload,
) -> FirewallPortContractFuture<'a>;
