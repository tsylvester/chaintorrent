//! Cohesive `dyn`-compatible port-contract driver and subject-factory traits, [`RedirectPortSubstituteSubjectFactory`], [`RedirectPortSubstituteContractDriver`], and four-slot port-contract runner types for [`super`].

use std::future::Future;
use std::num::NonZeroU64;
use std::pin::Pin;
use std::sync::Arc;

use boundary_wrappers::secret_wrapper::SecretWrapper;
use idempotency_store_port::call::IdempotencyStoreCallDeps;
use idempotency_store_port::declaration::{
    IdempotencyStoreDeclaration, IdempotencyStoreIdentifier, IdempotencyStorePlanParams,
};
use idempotency_store_port::port_substitute::{
    IdempotencyStorePortSubstitute, IdempotencyStoreSubstituteSubjectFactory,
};
use protocol_products::merkle_commitment::MerkleRootProduct;

use crate::call::RedirectPortHandle;
use crate::declaration::{
    RedirectIdentifier, RedirectMemberDeclaration, RedirectPresentRootForm,
    RedirectPriorConfigBaseline, RedirectScope, RedirectScopedBinding, RedirectScopedBindingForm,
};
use crate::error::RedirectError;

use super::interface_identifiers_and_errors::{
    RedirectPortContractCheck, RedirectPortContractRunnerReturn,
};
use super::interface_substitute::RedirectPortSubstitute;

/// Control parameters for [`IRedirectPortContractDriver::advance_subject_clock`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AdvanceRedirectContractClockParams {
    /// Deterministic virtual-clock delta in Unix milliseconds.
    pub delta_millis: u64,
}

/// Fieldless invocation payload for [`IRedirectPortContractDriver::advance_subject_clock`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AdvanceRedirectContractClockPayload;

/// Direct two-arm clock advancement return alias for [`IRedirectPortContractDriver::advance_subject_clock`].
pub type AdvanceRedirectContractClockReturn = Result<u64, Box<RedirectError>>;

/// Control parameters for [`IRedirectPortContractDriver::inject_host_config_drift`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct InjectRedirectHostDriftParams {
    /// Target redirect scope checked against `scoped_binding_form.scope()`.
    pub scope: RedirectScope,
    /// Expected closed scoped-binding form checked against `payload.scoped_binding`.
    pub scoped_binding_form: RedirectScopedBindingForm,
    /// Present host-configuration root form governing the emitted drifted [`MerkleRootProduct`].
    pub drifted_root_form: RedirectPresentRootForm,
    /// Deterministic `32`-byte seed distinguishing drifted configuration commitments.
    pub drift_seed: [u8; 32],
}

/// Control payload for [`IRedirectPortContractDriver::inject_host_config_drift`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InjectRedirectHostDriftPayload {
    /// Runtime scoped binding identifying the target host configuration file.
    pub scoped_binding: RedirectScopedBinding,
}

/// Direct two-arm drift-injection return alias for [`IRedirectPortContractDriver::inject_host_config_drift`].
pub type InjectRedirectHostDriftReturn = Result<MerkleRootProduct, Box<RedirectError>>;

/// Cohesive, dynamically dispatchable (`dyn`-compatible, `Send + Sync`) port-contract driver advancing subject clocks and injecting external host configuration drift without wall-clock sleeps (`SI-07`, `IC-06`, `XA-03`).
pub trait IRedirectPortContractDriver: Send + Sync {
    /// Advances the prepared subject's clock (and its paired idempotency store clock) by `params.delta_millis` and returns the updated Unix timestamp in milliseconds.
    fn advance_subject_clock(
        &self,
        params: AdvanceRedirectContractClockParams,
        payload: AdvanceRedirectContractClockPayload,
    ) -> AdvanceRedirectContractClockReturn;

    /// Injects external host configuration drift at `payload.scoped_binding` and returns the resulting distinct non-zero drifted [`MerkleRootProduct`].
    fn inject_host_config_drift(
        &self,
        params: InjectRedirectHostDriftParams,
        payload: InjectRedirectHostDriftPayload,
    ) -> InjectRedirectHostDriftReturn;
}

/// Shared dynamically dispatchable [`IRedirectPortContractDriver`] handle.
pub type SharedRedirectPortContractDriver = Arc<dyn IRedirectPortContractDriver>;

/// Pre-seeded host configuration entry handed to [`IRedirectPortContractSubjectFactory::prepare_port_contract_subject`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RedirectInitialHostConfig {
    /// Target redirect scope checked against `scoped_binding_form.scope()`.
    pub scope: RedirectScope,
    /// Expected closed scoped-binding form checked against `scoped_binding`.
    pub scoped_binding_form: RedirectScopedBindingForm,
    /// Runtime scoped binding identifying the target host configuration file.
    pub scoped_binding: RedirectScopedBinding,
    /// Expected present host-configuration root form checked against `prior_baseline`.
    pub prior_config_root_form: RedirectPresentRootForm,
    /// Pre-mutation host configuration baseline (`PriorAbsent` or `PriorPresent`).
    pub prior_baseline: RedirectPriorConfigBaseline,
}

/// Control parameters for [`IRedirectPortContractSubjectFactory::prepare_port_contract_subject`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PrepareRedirectPortContractSubjectParams {
    /// Initial virtual-clock Unix timestamp in milliseconds (`>= MIN_ISSUED_AT_UNIX_MILLIS`).
    pub initial_unix_millis: u64,
}

/// Control payload for [`IRedirectPortContractSubjectFactory::prepare_port_contract_subject`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PrepareRedirectPortContractSubjectPayload {
    /// Optional pre-seeded host configuration baselines applied before returning the subject.
    pub initial_host_configs: Vec<RedirectInitialHostConfig>,
}

/// Fresh isolated port-contract subject pairing its declaration, redirect port handle, idempotency store collaborators, starting timestamp, and virtual clock/drift driver (`SI-07`, `IC-06`, `XA-03`).
#[derive(Clone)]
pub struct PreparedRedirectPortContractSubject {
    /// Selected package-manager redirect member capability declaration.
    pub declaration: RedirectMemberDeclaration,
    /// Shared dynamically dispatchable [`crate::port::IRedirectPort`] handle under verification.
    pub port: RedirectPortHandle,
    /// Registered durable idempotency-store collaborator map wired to the same store backing `port`.
    pub idempotency_store: IdempotencyStoreCallDeps,
    /// Selected durable idempotency-store member identifier inside `idempotency_store.members`.
    pub store_member: IdempotencyStoreIdentifier,
    /// Holder-scoped least-authority namespace, timing policy, tables, and operations for store calls.
    pub store_plan_params: IdempotencyStorePlanParams,
    /// Starting virtual-clock Unix timestamp in milliseconds.
    pub current_unix_millis: u64,
    /// Virtual clock and external drift driver bound to `port` and its paired idempotency store.
    pub driver: SharedRedirectPortContractDriver,
}

/// Direct two-arm subject-preparation return alias for [`IRedirectPortContractSubjectFactory::prepare_port_contract_subject`].
pub type PrepareRedirectPortContractSubjectReturn =
    Result<PreparedRedirectPortContractSubject, Box<RedirectError>>;

/// Cohesive, dynamically dispatchable (`dyn`-compatible, `Send + Sync`) subject factory preparing isolated virtual-clock-driven redirect subjects for [`super::run_redirect_port_contract`] (`SI-07`, `IC-06`, `XA-03`).
pub trait IRedirectPortContractSubjectFactory: Send + Sync {
    /// Prepares a fresh isolated [`PreparedRedirectPortContractSubject`] initialized at `params.initial_unix_millis` and seeded with `payload.initial_host_configs`.
    fn prepare_port_contract_subject(
        &self,
        params: PrepareRedirectPortContractSubjectParams,
        payload: PrepareRedirectPortContractSubjectPayload,
    ) -> PrepareRedirectPortContractSubjectReturn;
}

/// Shared dynamically dispatchable [`IRedirectPortContractSubjectFactory`] handle.
pub type SharedRedirectPortContractSubjectFactory = Arc<dyn IRedirectPortContractSubjectFactory>;

/// Constructor parameters for [`RedirectPortSubstituteSubjectFactory::try_new`].
#[derive(Clone)]
pub struct RedirectPortSubstituteSubjectFactoryConstructorParams {
    /// Redirect member capability declaration shared across prepared substitute subjects.
    pub declaration: RedirectMemberDeclaration,
    /// Default initial virtual-clock Unix timestamp in milliseconds (`>= MIN_ISSUED_AT_UNIX_MILLIS`).
    pub default_initial_unix_millis: u64,
    /// Non-zero `32`-byte `SecretFormDescriptor::DerivedKeyMaterial` key for redirect fingerprinting and config root derivation.
    pub digest_key: SecretWrapper,
    /// Durable idempotency-store capability declaration shared across prepared paired store substitutes.
    pub store_declaration: IdempotencyStoreDeclaration,
    /// Holder-scoped least-authority namespace, timing policy, tables, and operations for store calls.
    pub store_plan_params: IdempotencyStorePlanParams,
    /// Non-zero `32`-byte `SecretFormDescriptor::WrappingKey` authenticating and encrypting at-rest custody slots in paired store substitutes.
    pub store_wrapping_key: SecretWrapper,
}

/// Validated subject factory constructing isolated paired [`RedirectPortSubstitute`] and [`IdempotencyStorePortSubstitute`] instances (`SI-07`, `IC-06`, `XA-03`).
#[derive(Clone)]
pub struct RedirectPortSubstituteSubjectFactory {
    pub(super) declaration: RedirectMemberDeclaration,
    pub(super) default_initial_unix_millis: NonZeroU64,
    pub(super) digest_key: SecretWrapper,
    pub(super) store_plan_params: IdempotencyStorePlanParams,
    pub(super) store_factory: IdempotencyStoreSubstituteSubjectFactory,
}

/// Driver pairing one prepared [`RedirectPortSubstitute`] with its backing [`IdempotencyStorePortSubstitute`] behind [`IRedirectPortContractDriver`].
#[derive(Clone)]
pub struct RedirectPortSubstituteContractDriver {
    pub(super) redirect_substitute: RedirectPortSubstitute,
    pub(super) store_substitute: IdempotencyStorePortSubstitute,
}

/// Collaborator dependencies for [`super::run_redirect_port_contract`].
#[derive(Clone)]
pub struct RedirectPortContractRunnerDeps {
    /// Subject factory constructing isolated virtual-clock-driven redirect subjects per check.
    pub subject_factory: SharedRedirectPortContractSubjectFactory,
}

/// Deterministic seed, sample-count, and starting-clock parameters for [`super::run_redirect_port_contract`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RedirectPortContractRunnerParams {
    /// `32`-byte `ChaCha` PRNG seed driving deterministic `proptest` sample generation.
    pub seed: [u8; 32],
    /// Generated `proptest` samples executed per check (`>= 1`).
    pub sample_count: u32,
    /// Starting virtual-clock Unix timestamp in milliseconds (`>= MIN_ISSUED_AT_UNIX_MILLIS`).
    pub initial_unix_millis: u64,
}

/// Persisted deterministic regression case replayed ahead of generated batches by [`super::run_redirect_port_contract`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RedirectPortContractRegressionCase {
    /// Closed [`RedirectPortContractCheck`] targeted by this regression case.
    pub check: RedirectPortContractCheck,
    /// Secret-free diagnostic label identifying the replayed regression case.
    pub case_label: String,
    /// Deterministic `32`-byte PRNG seed reproducing this regression case.
    pub seed: [u8; 32],
}

/// Invocation payload for [`super::run_redirect_port_contract`] carrying persisted regression cases.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RedirectPortContractRunnerPayload {
    /// Ordered list of persisted regression cases replayed ahead of generated batches.
    pub regression_cases: Vec<RedirectPortContractRegressionCase>,
}

/// Summary report returned when all ten [`RedirectPortContractCheck`] checks pass (`SI-07`, `IC-06`, `XA-03`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RedirectPortContractReport {
    /// Redirect member identifier reported by the subject's [`RedirectMemberDeclaration`].
    pub member_identifier: RedirectIdentifier,
    /// Number of closed [`RedirectPortContractCheck`] checks verified (`10`).
    pub verified_check_count: u16,
    /// Total deterministic, regression, and seeded cases verified across all ten checks.
    pub verified_case_count: u32,
}

/// Heap-allocated sendable future returned by [`super::run_redirect_port_contract`].
pub type RedirectPortContractRunnerFuture<'a> =
    Pin<Box<dyn Future<Output = RedirectPortContractRunnerReturn> + Send + 'a>>;

/// Standalone four-slot function pointer signature implemented by [`super::run_redirect_port_contract`].
pub type RunRedirectPortContractFn = for<'a> fn(
    &'a RedirectPortContractRunnerDeps,
    RedirectPortContractRunnerParams,
    RedirectPortContractRunnerPayload,
) -> RedirectPortContractRunnerFuture<'a>;
