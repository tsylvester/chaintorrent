//! Public family-call collaborators, parameters, direct return/function-pointer aliases, and `test-support` contract type re-exports for [`super`].

use std::collections::BTreeMap;
use std::sync::Arc;

use crate::declaration::FirstFinderStageIdentifier;
use crate::port::{
    FirstFinderStageCallFuture, FirstFinderStagePortParams, FirstFinderStagePortPayload,
    FirstFinderStagePortReturn, IFirstFinderStagePort,
};

#[cfg(any(test, feature = "test-support"))]
pub use super::interface_contract::{
    FirstFinderStageBoundCheckCase, FirstFinderStageConsumerContractFn,
    FirstFinderStageConsumerContractFuture, FirstFinderStageConsumerContractParams,
    FirstFinderStageConsumerContractPayload, FirstFinderStageConsumerContractReport,
    FirstFinderStageConsumerContractReturn, FirstFinderStageContractDeps,
    FirstFinderStageContractSection, FirstFinderStageContractViolation,
    FirstFinderStageEmittedProductSlot, FirstFinderStageMalformedInputCase,
    FirstFinderStageProducerContractCase, FirstFinderStageProducerContractFn,
    FirstFinderStageProducerContractFuture, FirstFinderStageProducerContractParams,
    FirstFinderStageProducerContractPayload, FirstFinderStageProducerContractReport,
    FirstFinderStageProducerContractReturn, FirstFinderStageUnacceptedFormCase,
    FirstFinderStageUnacceptedInvocation, MAX_CONTRACT_RUNNER_CASES,
};

/// Constructor parameters for [`FirstFinderStageCallDeps::from_members`] pairing closed [`FirstFinderStageIdentifier`] keys with dynamically dispatchable [`IFirstFinderStagePort`] handles (`FF-01` to `FF-09`, `CR-05`).
#[derive(Clone)]
pub struct FirstFinderStageCallDepsParams {
    /// Registered `first-finder-stage-port` members keyed by totally ordered [`FirstFinderStageIdentifier`].
    pub members: BTreeMap<FirstFinderStageIdentifier, Arc<dyn IFirstFinderStagePort>>,
}

/// Collaborator map keyed by totally ordered [`FirstFinderStageIdentifier`] over dynamically dispatchable [`IFirstFinderStagePort`] handles (`FF-01` to `FF-09`, `CR-05`).
///
/// # Examples
///
/// ```
/// // Covers: FF-01@v3, FF-02@v3, FF-03@v3, BRANCH-CALL-DEPS-FROM-MEMBERS-AND-ACCESSORS, BRANCH-CALL-DIAGNOSTICS-SECRET-FREE
/// // Contract: FirstFinderStageCallDeps::from_members stores dynamically dispatchable port handles under FirstFinderStageIdentifier keys, exposes lookup and cardinality accessors, and formats identifier-only Debug output without leaking concrete types.
/// // Arrange: an empty FirstFinderStageCallDepsParams and a populated map registering FirstFinderStageIdentifier::Bootstrap.
/// // Act: construct both maps via FirstFinderStageCallDeps::from_members, query accessors, and format Debug.
/// // Assert: empty map reports len 0 and is_empty true; populated map reports is_empty false, len 1, contains Bootstrap, get Some, registered_identifiers {Bootstrap}, and renders "bootstrap" without concrete type names.
/// use std::collections::{BTreeMap, BTreeSet};
/// use std::sync::Arc;
///
/// use first_finder_stage_port::call::{
///     FirstFinderStageCallDeps, FirstFinderStageCallDepsParams,
/// };
/// use first_finder_stage_port::declaration::{
///     FirstFinderBootstrapPhase, FirstFinderStageIdentifier,
/// };
/// use first_finder_stage_port::error::{
///     FirstFinderFailedCapability, FirstFinderRecoveryAction, FirstFinderStageError,
///     FirstFinderValidatedErrorParams, FirstFinderValidatedErrorPayload,
///     FirstFinderValueRefusalDetail,
/// };
/// use first_finder_stage_port::port::{
///     FirstFinderStageCallFuture, FirstFinderStagePortParams, FirstFinderStagePortPayload,
///     IFirstFinderStagePort,
/// };
///
/// struct DocPort;
/// impl IFirstFinderStagePort for DocPort {
///     fn invoke<'a>(
///         &'a self,
///         _params: FirstFinderStagePortParams,
///         _payload: FirstFinderStagePortPayload,
///     ) -> FirstFinderStageCallFuture<'a> {
///         Box::pin(async {
///             Err(FirstFinderStageError::from_validated(
///                 FirstFinderValidatedErrorParams {
///                     phase: FirstFinderBootstrapPhase::ForegroundCasServe,
///                     failed_capability: FirstFinderFailedCapability::StageAdmission,
///                     recovery_action: FirstFinderRecoveryAction::CorrectPlanOrFormDeclaration,
///                     payload: FirstFinderValidatedErrorPayload::ValueRefusalDetail {
///                         detail: FirstFinderValueRefusalDetail::UnselectedIdentifier {
///                             identifier: FirstFinderStageIdentifier::Bootstrap,
///                         },
///                         unconsumed_inputs: None,
///                     },
///                 },
///             ))
///         })
///     }
/// }
///
/// // Arrange & Act
/// let empty = FirstFinderStageCallDeps::from_members(FirstFinderStageCallDepsParams {
///     members: BTreeMap::new(),
/// });
/// let doc_port: Arc<dyn IFirstFinderStagePort> = Arc::new(DocPort);
/// let populated = FirstFinderStageCallDeps::from_members(FirstFinderStageCallDepsParams {
///     members: BTreeMap::from([(FirstFinderStageIdentifier::Bootstrap, doc_port)]),
/// });
/// let rendered = format!("{populated:?}");
///
/// // Assert
/// assert!(empty.is_empty());
/// assert_eq!(empty.len(), 0);
/// assert!(!populated.is_empty());
/// assert_eq!(populated.len(), 1);
/// assert!(populated.contains(FirstFinderStageIdentifier::Bootstrap));
/// assert!(populated.get(FirstFinderStageIdentifier::Bootstrap).is_some());
/// assert_eq!(
///     populated.registered_identifiers(),
///     BTreeSet::from([FirstFinderStageIdentifier::Bootstrap])
/// );
/// assert!(rendered.contains("bootstrap"));
/// assert!(!rendered.contains("DocPort"));
/// ```
#[derive(Clone)]
pub struct FirstFinderStageCallDeps {
    pub(super) members: BTreeMap<FirstFinderStageIdentifier, Arc<dyn IFirstFinderStagePort>>,
}

/// Fixed-plan call parameters pairing a closed [`FirstFinderStageIdentifier`] with already-validated [`FirstFinderStagePortParams`] (`FF-01` to `FF-09`, `CR-05`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FirstFinderStageCallParams {
    /// Selected closed `first-finder-stage-port` family member identifier.
    pub identifier: FirstFinderStageIdentifier,
    /// Already-validated fixed-plan port parameters forwarded to [`IFirstFinderStagePort::invoke`].
    pub port_params: FirstFinderStagePortParams,
}

/// Direct family-call payload alias carrying [`FirstFinderStagePortPayload`] (`Fresh` foreground ingest or durable bootstrap, or key-only `ResumeByKey`).
pub type FirstFinderStageCallPayload = FirstFinderStagePortPayload;

/// Direct two-arm family-call return alias (`Result<FirstFinderStageOutput, FirstFinderStageError>`) carrying zero per-function return wrapper.
pub type FirstFinderStageCallReturn = FirstFinderStagePortReturn;

/// Named function-pointer signature alias for [`super::call_first_finder_stage`].
pub type CallFirstFinderStageFn = for<'a> fn(
    &'a FirstFinderStageCallDeps,
    FirstFinderStageCallParams,
    FirstFinderStageCallPayload,
) -> FirstFinderStageCallFuture<'a>;
