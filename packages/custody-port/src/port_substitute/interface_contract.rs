//! Cohesive `dyn`-compatible port-contract fault-controller and subject-factory traits, [`CustodySubstituteSubjectFactory`], four-slot async runner types, and internal helper aliases for [`super`].

use std::future::Future;
use std::num::NonZeroU64;
use std::pin::Pin;
use std::sync::Arc;

use boundary_wrappers::secret_wrapper::SecretWrapper;

use crate::call::CustodyCallMember;
use crate::declaration::{CustodyIdentifier, CustodyMemberDeclaration};
use crate::error::CustodyError;
use crate::port::{CustodyFamilyOutput, CustodyPortReturn};

use super::interface_identifiers_and_errors::{
    CustodyPortContractError, CustodyPortContractReturn, CustodySubstituteMemberError,
    CustodySubstituteState, PrepareCustodyPortContractSubjectReturn,
    SetCustodyContractFaultStateReturn,
};
use super::interface_substitute::PreparedCustodyMutation;

/// Control parameters for [`ICustodyPortContractFaultController::set_fault_state`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SetCustodyContractFaultStateParams {
    /// Target [`CustodySubstituteState`] active for subsequent subject invocations.
    pub target_state: CustodySubstituteState,
}

/// Fieldless invocation payload for [`ICustodyPortContractFaultController::set_fault_state`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SetCustodyContractFaultStatePayload;

/// Cohesive, dynamically dispatchable fault controller transitioning a prepared port-contract subject across explicit outer-edge states.
pub trait ICustodyPortContractFaultController: Send + Sync {
    /// Transitions the prepared subject to `params.target_state` and returns its prior [`CustodySubstituteState`].
    fn set_fault_state(
        &self,
        params: SetCustodyContractFaultStateParams,
        payload: SetCustodyContractFaultStatePayload,
    ) -> SetCustodyContractFaultStateReturn;
}

/// Shared dynamically dispatchable [`ICustodyPortContractFaultController`] handle.
pub type SharedCustodyPortContractFaultController = Arc<dyn ICustodyPortContractFaultController>;

/// Fresh isolated port-contract subject pairing its registered [`CustodyCallMember`] with an optional fault controller.
#[derive(Clone)]
pub struct PreparedCustodyPortContractSubject {
    /// Isolated custody member declaration and dynamically dispatchable port handle under test.
    pub member: CustodyCallMember,
    /// Optional fault controller (`Some` on substitutes and deterministic fixture harnesses; `None` on live OS keyrings).
    pub fault_controller: Option<SharedCustodyPortContractFaultController>,
}

/// Control parameters for [`ICustodyPortContractSubjectFactory::prepare_port_contract_subject`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PrepareCustodyPortContractSubjectParams {
    /// Initial explicit [`CustodySubstituteState`] for the prepared subject.
    pub initial_state: CustodySubstituteState,
    /// Initial deterministic Unix timestamp in milliseconds (`>= MIN_ISSUED_AT_UNIX_MILLIS`).
    pub initial_unix_millis: u64,
}

/// Fieldless invocation payload for [`ICustodyPortContractSubjectFactory::prepare_port_contract_subject`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PrepareCustodyPortContractSubjectPayload;

/// Cohesive, dynamically dispatchable subject factory preparing isolated custody subjects for [`super::run_custody_port_contract`].
pub trait ICustodyPortContractSubjectFactory: Send + Sync {
    /// Prepares a fresh isolated [`PreparedCustodyPortContractSubject`] initialized at `params`.
    fn prepare_port_contract_subject(
        &self,
        params: PrepareCustodyPortContractSubjectParams,
        payload: PrepareCustodyPortContractSubjectPayload,
    ) -> PrepareCustodyPortContractSubjectReturn;
}

/// Shared dynamically dispatchable [`ICustodyPortContractSubjectFactory`] handle.
pub type SharedCustodyPortContractSubjectFactory = Arc<dyn ICustodyPortContractSubjectFactory>;

/// Constructor parameters for [`CustodySubstituteSubjectFactory::try_new`].
#[derive(Clone, PartialEq, Eq)]
pub struct CustodySubstituteSubjectFactoryConstructorParams {
    /// Custody member capability declaration shared across prepared substitute subjects.
    pub declaration: CustodyMemberDeclaration,
    /// Default initial Unix timestamp in milliseconds (`>= MIN_ISSUED_AT_UNIX_MILLIS`).
    pub default_initial_unix_millis: u64,
    /// Non-zero `32`-byte `SecretFormDescriptor::WrappingKey` authenticating and encrypting at-rest custody material.
    pub wrapping_key: SecretWrapper,
}

/// Validated subject factory constructing isolated [`super::CustodyPortSubstitute`] instances for [`super::run_custody_port_contract`].
///
/// # Examples
///
/// ```
/// // Covers: IW-02@v3, XA-03@v3, BRANCH-SETUP-VALID-CONSTRUCTED, BRANCH-FACTORY-PREPARE-SUBJECT-AND-FAULT-CONTROLLER
/// // Contract: CustodySubstituteSubjectFactory::try_new validates wrapping key and timestamp, exposes accessors, and prepares isolated subjects with a working fault controller.
/// // Arrange: valid CustodySubstituteSubjectFactoryConstructorParams at initial timestamp 1_700_000_000_000.
/// // Act: construct the factory via try_new, prepare a Healthy subject, and transition its fault controller to ContendedLease.
/// // Assert: accessors match, subject carries Some(fault_controller), and set_fault_state returns Ok(Healthy).
/// use custody_port::port_substitute::{
///     CustodySubstituteState, CustodySubstituteSubjectFactory,
///     CustodySubstituteSubjectFactoryConstructorParamsOverrides,
///     ICustodyPortContractSubjectFactory, PrepareCustodyPortContractSubjectParamsOverrides,
///     PrepareCustodyPortContractSubjectPayloadOverrides,
///     SetCustodyContractFaultStateParamsOverrides, SetCustodyContractFaultStatePayloadOverrides,
///     build_custody_substitute_subject_factory_constructor_params,
///     build_prepare_custody_port_contract_subject_params,
///     build_prepare_custody_port_contract_subject_payload,
///     build_set_custody_contract_fault_state_params,
///     build_set_custody_contract_fault_state_payload,
/// };
///
/// // Arrange
/// let params = build_custody_substitute_subject_factory_constructor_params(
///     CustodySubstituteSubjectFactoryConstructorParamsOverrides {
///         default_initial_unix_millis: Some(1_700_000_000_000),
///         ..Default::default()
///     },
/// );
///
/// // Act
/// let factory = CustodySubstituteSubjectFactory::try_new(params)?;
/// let prepared = factory.prepare_port_contract_subject(
///     build_prepare_custody_port_contract_subject_params(
///         PrepareCustodyPortContractSubjectParamsOverrides::default(),
///     ),
///     build_prepare_custody_port_contract_subject_payload(
///         PrepareCustodyPortContractSubjectPayloadOverrides,
///     ),
/// )?;
/// let controller = match prepared.fault_controller {
///     Some(controller) => controller,
///     None => return Err("substitute factory must expose fault controller".into()),
/// };
/// let previous = controller.set_fault_state(
///     build_set_custody_contract_fault_state_params(SetCustodyContractFaultStateParamsOverrides {
///         target_state: Some(CustodySubstituteState::ContendedLease),
///     }),
///     build_set_custody_contract_fault_state_payload(SetCustodyContractFaultStatePayloadOverrides),
/// )?;
///
/// // Assert
/// assert_eq!(factory.default_initial_unix_millis(), 1_700_000_000_000);
/// assert_eq!(factory.default_initial_nonzero_unix_millis().get(), 1_700_000_000_000);
/// assert_eq!(prepared.member.declaration, *factory.declaration());
/// assert_eq!(previous, CustodySubstituteState::Healthy);
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Clone, PartialEq, Eq)]
pub struct CustodySubstituteSubjectFactory {
    pub(super) declaration: CustodyMemberDeclaration,
    pub(super) default_initial_unix_millis: NonZeroU64,
    pub(super) wrapping_key: SecretWrapper,
}

/// Collaborator dependencies for [`super::run_custody_port_contract`].
#[derive(Clone)]
pub struct CustodyPortContractDeps {
    /// Subject factory constructing isolated custody port subjects per contract check.
    pub subject_factory: SharedCustodyPortContractSubjectFactory,
}

/// Deterministic seed, sample budget, and initial timestamp parameters for [`super::run_custody_port_contract`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CustodyPortContractParams {
    /// Deterministic `u64` seed driving `proptest` sample generation and key allocation.
    pub seed: u64,
    /// Sample count bounded to `MIN_CUSTODY_CONTRACT_SAMPLE_COUNT..=MAX_CUSTODY_CONTRACT_SAMPLE_COUNT`.
    pub sample_count: u32,
    /// Initial deterministic Unix timestamp in milliseconds (`>= MIN_ISSUED_AT_UNIX_MILLIS`).
    pub initial_unix_millis: u64,
}

/// Fieldless invocation payload for [`super::run_custody_port_contract`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CustodyPortContractPayload;

/// Summary report returned when all ten [`super::CustodyPortContractCheck`] checks pass.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CustodyPortContractReport {
    /// Custody adapter member identifier reported by the subject's [`CustodyMemberDeclaration`].
    pub member_identifier: CustodyIdentifier,
    /// Number of closed [`super::CustodyPortContractCheck`] checks verified (`10`).
    pub verified_check_count: u16,
    /// Total deterministic and seeded cases verified across all ten checks.
    pub verified_case_count: u32,
    /// Whether injected outer-edge fault checks executed (`true` when `fault_controller.is_some()`).
    pub outer_edge_fault_checks_executed: bool,
}

/// Heap-allocated sendable future returned by [`super::run_custody_port_contract`].
pub type CustodyPortContractFuture<'a> =
    Pin<Box<dyn Future<Output = CustodyPortContractReturn> + Send + 'a>>;

/// Four-slot standalone async function-pointer signature implemented by [`super::run_custody_port_contract`].
pub type RunCustodyPortContractFn = for<'a> fn(
    &'a CustodyPortContractDeps,
    CustodyPortContractParams,
    CustodyPortContractPayload,
) -> CustodyPortContractFuture<'a>;

pub(super) type InternalCryptoReturn<T> = Result<T, CustodySubstituteMemberError>;
pub(super) type InternalMutationPrepareReturn = Result<PreparedCustodyMutation, CustodyError>;
pub(super) type InternalContractCheckReturn = Result<u32, CustodyPortContractError>;
pub(super) type InternalContractSubjectReturn =
    Result<PreparedCustodyPortContractSubject, CustodyPortContractError>;
pub(super) type InternalContractOutputReturn =
    Result<CustodyFamilyOutput, CustodyPortContractError>;
pub(super) type InternalContractErrorReturn = Result<CustodyError, CustodyPortContractError>;
pub(super) type InternalInvokeReturn = CustodyPortReturn;
