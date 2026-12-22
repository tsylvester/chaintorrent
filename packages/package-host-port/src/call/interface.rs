//! Public family call aliases, registered-member dependency table, call parameters, and move-only invocation payload for [`super`].

use std::collections::BTreeMap;
use std::sync::Arc;

use boundary_wrappers::idempotency_primitives::StageIdempotencyKey;
use boundary_wrappers::single_use_wrapper::{SingleUseFormDescriptor, SingleUseWrapper};

use crate::declaration::{
    PackageHostIdentifier, PackageHostInputSlot, PackageHostMemberDeclaration,
    PackageHostStagePlanParams,
};
use crate::port::{
    IPackageHostPort, PackageHostCallFuture, PackageHostInput, PackageHostPortReturn,
};

#[cfg(any(test, feature = "test-support"))]
pub(super) use super::interface_contract::SingleUseRecoveryCheckCounts;
#[cfg(any(test, feature = "test-support"))]
pub use super::interface_contract::{
    DEFAULT_CONTRACT_CASES_PER_FORM, MAX_CONTRACT_CASES_PER_FORM, MIN_CONTRACT_CASES_PER_FORM,
    PackageHostAliasCorpusMap, PackageHostConsumerContractCheck, PackageHostConsumerContractFuture,
    PackageHostConsumerContractPayload, PackageHostConsumerContractReport,
    PackageHostConsumerContractReturn, PackageHostConsumerRegressionCase,
    PackageHostContractRunnerDeps, PackageHostContractRunnerParams, PackageHostContractSeedCorpus,
    PackageHostContractViolation, PackageHostPackumentCorpusMap, PackageHostProducerContractCheck,
    PackageHostProducerContractFuture, PackageHostProducerContractPayload,
    PackageHostProducerContractReport, PackageHostProducerContractReturn,
    RunPackageHostConsumerContractFn, RunPackageHostProducerContractFn,
};

/// Shared `Send + Sync + 'static` dynamically dispatchable handle to an [`IPackageHostPort`] member.
pub type SharedPackageHostPort = Arc<dyn IPackageHostPort>;

/// Move-only single-use input map keyed by [`PackageHostInputSlot`].
pub type PackageHostSingleUseInputMap = BTreeMap<PackageHostInputSlot, SingleUseWrapper>;

/// Non-secret single-use form descriptor map keyed by [`PackageHostInputSlot`].
pub type PackageHostSingleUseFormMap = BTreeMap<PackageHostInputSlot, SingleUseFormDescriptor>;

/// Deterministic registered-member map keyed by [`PackageHostIdentifier`].
pub type PackageHostRegisteredMemberMap =
    BTreeMap<PackageHostIdentifier, PackageHostRegisteredMember>;

/// Direct two-arm return alias for [`PackageHostCallDeps::try_new`].
pub type PackageHostCallDepsReturn = Result<PackageHostCallDeps, PackageHostCallDepsError>;

/// Direct two-arm return alias for [`super::call_package_host`] matching [`PackageHostPortReturn`] without a per-function return wrapper.
pub type PackageHostCallReturn = PackageHostPortReturn;

/// Family-call function pointer signature implemented by [`super::call_package_host`].
pub type CallPackageHostFn = for<'a> fn(
    &'a PackageHostCallDeps,
    PackageHostCallParams,
    PackageHostCallPayload,
) -> PackageHostCallFuture<'a>;

/// Validated constructor parameters pairing a member's [`PackageHostMemberDeclaration`] with its [`SharedPackageHostPort`] handle (`XA-01`, `PR-01`).
#[derive(Clone)]
pub struct ValidatedPackageHostRegisteredMemberParams {
    /// Static member declaration admitted during DAG fold and used for pre-decode receipt gating.
    pub declaration: PackageHostMemberDeclaration,
    /// Shared dynamically dispatchable port handle cloned ahead of `.await`.
    pub port: SharedPackageHostPort,
}

/// Declaration-paired registered `package-host-port` family member (`Clone`, secret-free `Debug`, `Send + Sync + 'static`; `XA-01`, `PR-01`).
#[derive(Clone)]
pub struct PackageHostRegisteredMember {
    pub(super) declaration: PackageHostMemberDeclaration,
    pub(super) port: SharedPackageHostPort,
}

/// Constructor parameters for [`PackageHostCallDepsError::new`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PackageHostCallDepsErrorConstructorParams {
    /// Map key under which the mismatched member was supplied.
    pub map_key: PackageHostIdentifier,
    /// Member identifier declared inside the registered member's [`PackageHostMemberDeclaration`].
    pub declared_identifier: PackageHostIdentifier,
}

/// Secret-free key-alignment error returned by [`PackageHostCallDeps::try_new`] when a map key disagrees with `member.identifier()` (`XA-01`).
///
/// # Examples
///
/// ```
/// // Covers: XA-01, BRANCH-CALL-DEPS-TRY-NEW-KEY-MISMATCH-REFUSED
/// // Contract: PackageHostCallDepsError exposes map_key and declared_identifier, renders canonical identifier names on Display, and returns None from Error::source.
/// // Arrange: PackageHostCallDepsErrorConstructorParams pairing PackageHostIdentifier::Npm on both fields.
/// // Act: construct PackageHostCallDepsError::new, read accessors, format Display, and inspect Error::source.
/// // Assert: map_key and declared_identifier equal Npm, Display contains "npm", and source() is None.
/// use std::error::Error;
///
/// use package_host_port::call::{
///     PackageHostCallDepsError, PackageHostCallDepsErrorConstructorParams,
/// };
/// use package_host_port::declaration::PackageHostIdentifier;
///
/// // Arrange
/// let params = PackageHostCallDepsErrorConstructorParams {
///     map_key: PackageHostIdentifier::Npm,
///     declared_identifier: PackageHostIdentifier::Npm,
/// };
///
/// // Act
/// let error = PackageHostCallDepsError::new(params);
/// let rendered = format!("{error}");
///
/// // Assert
/// assert_eq!(error.map_key(), PackageHostIdentifier::Npm);
/// assert_eq!(error.declared_identifier(), PackageHostIdentifier::Npm);
/// assert!(rendered.contains("npm"));
/// assert!(error.source().is_none());
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PackageHostCallDepsError {
    pub(super) map_key: PackageHostIdentifier,
    pub(super) declared_identifier: PackageHostIdentifier,
}

/// Fieldless constructor parameters for [`PackageHostCallDeps::from_empty`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct EmptyPackageHostCallDepsParams {}

/// Single-member registration parameters for [`PackageHostCallDeps::from_single_member`] and [`PackageHostCallDeps::with_registered_member`].
#[derive(Clone, Debug)]
pub struct SinglePackageHostMemberDepsParams {
    /// Registered member keyed automatically under `member.identifier()`.
    pub member: PackageHostRegisteredMember,
}

/// Validated-map constructor parameters for [`PackageHostCallDeps::try_new`].
#[derive(Clone)]
pub struct PackageHostCallDepsConstructorParams {
    /// Candidate member table checked for `map_key == member.identifier()` across every entry.
    pub members: PackageHostRegisteredMemberMap,
}

/// `BTreeMap`-backed registered-member dependency table for [`super::call_package_host`] enforcing `map_key == member.identifier()` across all entries (`XA-01`, `PR-01`).
///
/// # Examples
///
/// ```
/// // Covers: XA-01, PR-01, BRANCH-CALL-DEPS-INFALLIBLE-WIRING-AND-INSPECT, BRANCH-CALL-DEPS-TRY-NEW-VALID
/// // Contract: PackageHostCallDeps::from_empty and PackageHostCallDeps::try_new on an empty map produce an empty table exposing zero members and secret-free Debug output.
/// // Arrange: EmptyPackageHostCallDepsParams and an empty PackageHostCallDepsConstructorParams.
/// // Act: construct via from_empty and try_new, then inspect len, is_empty, registered_identifiers, and Debug output.
/// // Assert: both tables report len == 0, is_empty == true, and empty registered_identifiers, and the from_empty Debug text names PackageHostCallDeps.
/// use std::collections::BTreeMap;
///
/// use package_host_port::call::{
///     EmptyPackageHostCallDepsParams, PackageHostCallDeps, PackageHostCallDepsConstructorParams,
///     PackageHostCallDepsError,
/// };
///
/// // Arrange
/// let empty_params = EmptyPackageHostCallDepsParams {};
/// let map_params = PackageHostCallDepsConstructorParams {
///     members: BTreeMap::new(),
/// };
///
/// // Act
/// let from_empty = PackageHostCallDeps::from_empty(empty_params);
/// let from_try_new = PackageHostCallDeps::try_new(map_params)?;
/// let debug_text = format!("{from_empty:?}");
///
/// // Assert
/// assert_eq!(from_empty.len(), 0);
/// assert!(from_empty.is_empty());
/// assert!(from_empty.registered_identifiers().is_empty());
/// assert_eq!(from_try_new.len(), 0);
/// assert!(from_try_new.is_empty());
/// assert!(from_try_new.registered_identifiers().is_empty());
/// assert!(debug_text.contains("PackageHostCallDeps"));
/// # Ok::<(), PackageHostCallDepsError>(())
/// ```
#[derive(Clone)]
pub struct PackageHostCallDeps {
    pub(super) members: PackageHostRegisteredMemberMap,
}

/// Fold-admitted family call dispatch parameters pairing target [`PackageHostIdentifier`] with [`PackageHostStagePlanParams`] (`XA-01`, `PR-01`, `PR-02`, `PR-09`).
///
/// # Examples
///
/// ```
/// // Covers: XA-01, PR-01, PR-02, PR-09, BRANCH-CALL-PARAMS-AND-PAYLOAD-CONVERSION
/// // Contract: PackageHostCallParams::port_params projects plan_params across loopback serving (PR-01), client-evidence alias resolution (PR-02), and zero-metadata-store packument synthesis (PR-09) onto their active input and output slots.
/// // Arrange: three PackageHostCallParams targeting ServeLoopbackRequest, ResolveClientEvidenceAlias, and SynthesizePortablePackument under Npm.
/// // Act: project each into PackageHostPortParams via port_params() and inspect expected_input_slot() and expected_output_slot().
/// // Assert: each operation projects to its exact PackageHostInputSlot and PackageHostOutputSlot pair.
/// use package_host_port::call::PackageHostCallParams;
/// use package_host_port::declaration::{
///     AliasEvidencePolicy, DistTagsTrustClass, MetadataStorePolicy, PackageHostAuthorityScope,
///     PackageHostIdentifier, PackageHostInputSlot, PackageHostOperationKind, PackageHostOutputSlot,
///     PackageHostStagePlanParams, PackageNamespaceIdentifier, PreParseRequestCeiling,
///     PreParseRequestCeilingConstructorParams, UpstreamRegistryAvailability,
/// };
/// use protocol_products::deployment_identity::DeploymentIdFormDescriptor;
/// use protocol_products::merkle_commitment::CommitmentSchemeId;
///
/// // Arrange
/// let ceiling = PreParseRequestCeiling::try_new(PreParseRequestCeilingConstructorParams {
///     max_bytes: 1_024,
/// })?;
/// let base_plan = PackageHostStagePlanParams {
///     operation_kind: PackageHostOperationKind::ServeLoopbackRequest,
///     namespace: PackageNamespaceIdentifier::Npm,
///     authority_scope: PackageHostAuthorityScope::ReadOnlyResolutionAndCasServe,
///     pre_parse_ceiling: ceiling,
///     evidence_policy: AliasEvidencePolicy::SignedStatementOrDecryptedIntegrity,
///     metadata_store_policy: MetadataStorePolicy::ZeroLocalMetadataStore,
///     dist_tags_trust: DistTagsTrustClass::BestEffortMutableSourceState,
///     upstream_availability: UpstreamRegistryAvailability::Available,
///     commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
///     deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
/// };
/// let loopback = PackageHostCallParams {
///     identifier: PackageHostIdentifier::Npm,
///     plan_params: base_plan,
/// };
/// let alias = PackageHostCallParams {
///     identifier: PackageHostIdentifier::Npm,
///     plan_params: PackageHostStagePlanParams {
///         operation_kind: PackageHostOperationKind::ResolveClientEvidenceAlias,
///         ..base_plan
///     },
/// };
/// let packument = PackageHostCallParams {
///     identifier: PackageHostIdentifier::Npm,
///     plan_params: PackageHostStagePlanParams {
///         operation_kind: PackageHostOperationKind::SynthesizePortablePackument,
///         ..base_plan
///     },
/// };
///
/// // Act
/// let loopback_port = loopback.port_params();
/// let alias_port = alias.port_params();
/// let packument_port = packument.port_params();
///
/// // Assert
/// assert_eq!(
///     loopback_port.expected_input_slot(),
///     PackageHostInputSlot::LoopbackInboundRequest
/// );
/// assert_eq!(
///     loopback_port.expected_output_slot(),
///     PackageHostOutputSlot::LoopbackOutboundResponse
/// );
/// assert_eq!(
///     alias_port.expected_input_slot(),
///     PackageHostInputSlot::AliasLookupQuery
/// );
/// assert_eq!(
///     alias_port.expected_output_slot(),
///     PackageHostOutputSlot::AliasResolutionRecord
/// );
/// assert_eq!(
///     packument_port.expected_input_slot(),
///     PackageHostInputSlot::PackumentSynthesisInput
/// );
/// assert_eq!(
///     packument_port.expected_output_slot(),
///     PackageHostOutputSlot::AssembledPortablePackument
/// );
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PackageHostCallParams {
    /// Selected package-host family member identifier.
    pub identifier: PackageHostIdentifier,
    /// Fixed stage plan parameters governing operation, ceilings, evidence policy, portability, and commitment posture.
    pub plan_params: PackageHostStagePlanParams,
}

/// Move-only fresh read-only invocation payload consumed by [`super::call_package_host`] (`!Clone`, `!Copy`, `Send + Sync + 'static`; `XA-01`, `PR-01`, `PR-02`, `PR-09`).
#[derive(Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct PackageHostCallPayload {
    /// Stage idempotency key narrowed to an execution scope before dispatch.
    pub idempotency_key: StageIdempotencyKey,
    /// Caller-supplied observation timestamp in Unix milliseconds (`>= MIN_ISSUED_AT_UNIX_MILLIS`) used for clock-free `duration_millis` telemetry.
    pub observed_at_unix_millis: u64,
    /// Fresh read-only package-host boundary input sum.
    pub input: PackageHostInput,
    /// Explicit single-use intake map retained solely so any misrouted single-use wrapper is refused fail-closed and returned intact by move inside [`crate::error::PackageHostError`].
    pub single_use_inputs: PackageHostSingleUseInputMap,
}
