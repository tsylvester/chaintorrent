//! Port-contract subject-factory and virtual-clock traits, [`CasSubstituteSubjectFactory`], runner dependencies/parameters/payload/report structs, and function-pointer alias for [`super`].

use std::num::NonZeroU64;
use std::sync::Arc;

use boundary_wrappers::secret_wrapper::SecretWrapper;

use crate::call::{
    CasConsumerRegressionCase, CasProducerRegressionCase, CasRegisteredMember,
    CasVerifiedTarballFixture,
};
use crate::declaration::{CasIdentifier, CasMemberDeclaration};
use crate::reconcile::CasReconcileRegisteredMember;

use super::interface_identifiers_and_errors::{
    AdvanceCasContractClockReturn, CasPortContractRunnerReturn, CasPortContractSubjectScenario,
    PrepareCasPortContractSubjectReturn,
};

/// Parameters consumed by [`ICasPortContractClock::advance_subject_clock`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AdvanceCasContractClockParams {
    /// Virtual-clock advance delta in Unix milliseconds.
    pub delta_millis: u64,
}

/// Fieldless invocation payload for [`ICasPortContractClock::advance_subject_clock`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AdvanceCasContractClockPayload;

/// Cohesive, dynamically dispatchable (`Send + Sync`) virtual-clock driver for port-contract subjects.
pub trait ICasPortContractClock: Send + Sync {
    /// Advances the subject's virtual clock by `params.delta_millis` and returns the updated Unix timestamp in milliseconds.
    fn advance_subject_clock(
        &self,
        params: AdvanceCasContractClockParams,
        payload: AdvanceCasContractClockPayload,
    ) -> AdvanceCasContractClockReturn;
}

/// Shared dynamically dispatchable [`ICasPortContractClock`] handle.
pub type SharedCasPortContractClock = Arc<dyn ICasPortContractClock>;

/// Parameters consumed by [`ICasPortContractSubjectFactory::prepare_port_contract_subject`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PrepareCasPortContractSubjectParams {
    /// Cohesive subject preparation mode (`Healthy` or `SymlinkContaminatedStaging`).
    pub scenario: CasPortContractSubjectScenario,
    /// Initial virtual-clock Unix timestamp in milliseconds (`>= MIN_ISSUED_AT_UNIX_MILLIS`).
    pub initial_unix_millis: u64,
    /// In-flight CAS lease window in milliseconds (`MIN_LEASE_DURATION_MILLIS..=MAX_LEASE_DURATION_MILLIS`).
    pub lease_duration_millis: u64,
}

/// Fieldless invocation payload for [`ICasPortContractSubjectFactory::prepare_port_contract_subject`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PrepareCasPortContractSubjectPayload;

/// Freshly prepared isolated CAS subject wiring `call_cas`, `reconcile_cas`, and virtual-clock control onto one shared backing store (`!Clone`, `!Copy`, metadata-only `Debug`).
pub struct PreparedCasPortContractSubject {
    /// Registered member handle wired into `call_cas` and baseline producer/consumer contract runners.
    pub call_member: CasRegisteredMember,
    /// Shared registered member handle wired into `reconcile_cas` over the same backing store.
    pub reconcile_member: CasReconcileRegisteredMember,
    /// Initial virtual-clock Unix timestamp in milliseconds on the prepared subject.
    pub current_unix_millis: u64,
    /// Virtual-clock driver bound to the same backing store.
    pub clock_driver: SharedCasPortContractClock,
}

/// Cohesive, dynamically dispatchable (`Send + Sync`) port-contract subject factory implemented by [`CasSubstituteSubjectFactory`] and `adapter-cas-filesystem`.
pub trait ICasPortContractSubjectFactory: Send + Sync {
    /// Prepares one fresh isolated CAS subject for `params.scenario`, `params.initial_unix_millis`, and `params.lease_duration_millis`.
    fn prepare_port_contract_subject(
        &self,
        params: PrepareCasPortContractSubjectParams,
        payload: PrepareCasPortContractSubjectPayload,
    ) -> PrepareCasPortContractSubjectReturn;
}

/// Shared dynamically dispatchable [`ICasPortContractSubjectFactory`] handle.
pub type SharedCasPortContractSubjectFactory = Arc<dyn ICasPortContractSubjectFactory>;

/// Constructor parameters for [`CasSubstituteSubjectFactory::try_new`].
#[derive(Clone, PartialEq, Eq)]
pub struct CasSubstituteSubjectFactoryConstructorParams {
    /// Static cohesive CAS member declaration shared across prepared substitutes.
    pub declaration: CasMemberDeclaration,
    /// Default initial virtual-clock Unix timestamp in milliseconds (`>= MIN_ISSUED_AT_UNIX_MILLIS`).
    pub default_initial_unix_millis: u64,
    /// Default in-flight CAS lease duration in milliseconds (`MIN_LEASE_DURATION_MILLIS..=MAX_LEASE_DURATION_MILLIS`).
    pub default_lease_duration_millis: u64,
    /// Non-zero `32`-byte `SecretFormDescriptor::DerivedKeyMaterial` fingerprint key shared across prepared substitutes.
    pub fingerprint_key: SecretWrapper,
}

/// Validated reusable factory preparing isolated [`super::CasPortSubstitute`] instances for [`super::run_cas_port_contract`] (`Clone`, form-descriptor-only `Debug`, `PartialEq`, `Eq`, `Send + Sync + 'static`).
///
/// # Examples
///
/// ```
/// // Covers: PR-04@v3, PR-05@v3, PR-06@v3, XA-03@v3, BRANCH-SETUP-VALID, BRANCH-SUBSTITUTE-FROM-SUBJECT-FACTORY, BRANCH-FACTORY-PREPARE-PORT-CONTRACT-SUBJECT, BRANCH-CONTRACT-CLOCK-ADVANCE-SUCCESS
/// // Contract: CasSubstituteSubjectFactory validates setup, prepares an isolated Healthy subject with shared clock driver, and advances virtual time through ICasPortContractClock.
/// // Arrange: valid CasSubstituteSubjectFactoryConstructorParams.
/// // Act: construct factory via try_new, prepare a Healthy subject at timestamp 1_700_000_000_000, and advance subject clock by 1_500ms.
/// // Assert: prepared subject reports current_unix_millis == 1_700_000_000_000 and clock driver returns 1_700_000_001_500.
/// use cas_port::port_substitute::{
///     AdvanceCasContractClockParamsOverrides, AdvanceCasContractClockPayloadOverrides,
///     CasPortContractSubjectScenario, CasSubstituteSubjectFactory,
///     ICasPortContractSubjectFactory, PrepareCasPortContractSubjectParamsOverrides,
///     PrepareCasPortContractSubjectPayloadOverrides, build_advance_cas_contract_clock_params,
///     build_advance_cas_contract_clock_payload,
///     build_cas_substitute_subject_factory_constructor_params,
///     build_prepare_cas_port_contract_subject_params,
///     build_prepare_cas_port_contract_subject_payload,
/// };
///
/// // Arrange
/// let factory = CasSubstituteSubjectFactory::try_new(
///     build_cas_substitute_subject_factory_constructor_params(Default::default()),
/// )?;
///
/// // Act
/// let prepared = factory.prepare_port_contract_subject(
///     build_prepare_cas_port_contract_subject_params(
///         PrepareCasPortContractSubjectParamsOverrides {
///             scenario: Some(CasPortContractSubjectScenario::Healthy),
///             initial_unix_millis: Some(1_700_000_000_000),
///             lease_duration_millis: Some(30_000),
///         },
///     ),
///     build_prepare_cas_port_contract_subject_payload(
///         PrepareCasPortContractSubjectPayloadOverrides,
///     ),
/// )?;
/// let updated = prepared.clock_driver.advance_subject_clock(
///     build_advance_cas_contract_clock_params(AdvanceCasContractClockParamsOverrides {
///         delta_millis: Some(1_500),
///     }),
///     build_advance_cas_contract_clock_payload(AdvanceCasContractClockPayloadOverrides),
/// )?;
///
/// // Assert
/// assert_eq!(prepared.current_unix_millis, 1_700_000_000_000);
/// assert_eq!(updated, 1_700_000_001_500);
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Clone, PartialEq, Eq)]
pub struct CasSubstituteSubjectFactory {
    pub(super) declaration: CasMemberDeclaration,
    pub(super) default_initial_unix_millis: NonZeroU64,
    pub(super) default_lease_duration_millis: u64,
    pub(super) fingerprint_key: SecretWrapper,
}

/// Dependencies bundle injected into [`super::run_cas_port_contract`] (`Clone`, metadata-only `Debug`).
#[derive(Clone)]
pub struct CasPortContractRunnerDeps {
    /// Shared subject factory preparing isolated CAS subjects across all seven port-contract suites.
    pub subject_factory: SharedCasPortContractSubjectFactory,
}

/// Parameters bundle configuring deterministic seeding and virtual timing for [`super::run_cas_port_contract`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CasPortContractRunnerParams {
    /// Deterministic `32`-byte `ChaCha` RNG seed.
    pub seed: [u8; 32],
    /// Number of seeded `proptest` cases (`>= 1`).
    pub seeded_cases: u32,
    /// Initial virtual-clock Unix timestamp in milliseconds (`>= MIN_ISSUED_AT_UNIX_MILLIS`).
    pub initial_unix_millis: u64,
    /// In-flight CAS and idempotency-store lease duration in milliseconds (`MIN_LEASE_DURATION_MILLIS..=MAX_LEASE_DURATION_MILLIS`).
    pub lease_duration_millis: u64,
}

/// Pure-data verified tarball fixtures and regression cases supplied to [`super::run_cas_port_contract`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CasPortContractRunnerPayload {
    /// Verified `CT-MERKLE-512-4K-V1` plaintext tarball fixtures covering every accepted codec and distinct roots.
    pub verified_tarball_fixtures: Vec<CasVerifiedTarballFixture>,
    /// Persisted producer-contract regression cases replayed during baseline verification.
    pub producer_regressions: Vec<CasProducerRegressionCase>,
    /// Persisted consumer-contract regression cases replayed during baseline verification.
    pub consumer_regressions: Vec<CasConsumerRegressionCase>,
}

/// Summary report returned on success by [`super::run_cas_port_contract`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CasPortContractReport {
    /// Verified CAS member identifier reported by the prepared subject declaration.
    pub member_identifier: CasIdentifier,
    /// Count of closed [`super::CasPortContractCheck`] suites verified (`7`).
    pub verified_check_count: u16,
    /// Total verified assertions and cases accumulated across all seven port-contract suites.
    pub verified_case_count: u64,
}

/// Four-slot standalone function-pointer signature implemented by [`super::run_cas_port_contract`].
pub type RunCasPortContractFn = fn(
    &CasPortContractRunnerDeps,
    CasPortContractRunnerParams,
    CasPortContractRunnerPayload,
) -> CasPortContractRunnerReturn;
