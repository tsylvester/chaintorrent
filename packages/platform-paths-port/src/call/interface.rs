//! Public production interface surface for [`super`] owning registered members, `BTreeMap`-backed family call dependencies, call parameters/payload, and named aliases.

use std::collections::BTreeMap;
use std::sync::Arc;

use boundary_wrappers::idempotency_primitives::ExecutionStageIdempotencyKey;

use crate::declaration::{
    PlatformPathsIdentifier, PlatformPathsMemberDeclaration, PlatformPathsPlanParameters,
};
use crate::port::{IPlatformPathsPort, PlatformPathsCallFuture, PlatformPathsInvocationEnvelope};

/// Ordered map of registered `platform-paths-port` members keyed strictly by [`PlatformPathsIdentifier`] (`SI-03`).
pub type PlatformPathsRegisteredMemberMap =
    BTreeMap<PlatformPathsIdentifier, PlatformPathsRegisteredMember>;

/// Direct two-arm return alias for [`PlatformPathsCallDeps::try_new`] with zero per-function return wrapper.
pub type PlatformPathsCallDepsReturn = Result<PlatformPathsCallDeps, PlatformPathsCallDepsError>;

/// Trusted four-slot family-call function-pointer alias matching [`super::call_platform_paths`].
pub type PlatformPathsCallFn = for<'a> fn(
    &'a PlatformPathsCallDeps,
    PlatformPathsCallParams,
    PlatformPathsCallPayload,
) -> PlatformPathsCallFuture<'a>;

/// Pre-validated constructor parameters for [`PlatformPathsRegisteredMember::from_validated`].
#[derive(Clone)]
pub struct ValidatedPlatformPathsRegisteredMemberParams {
    /// Validated static member declaration published by the registered OS adapter.
    pub declaration: PlatformPathsMemberDeclaration,
    /// Dynamically dispatchable OS platform-paths discovery port handle (`SI-03`).
    pub port: Arc<dyn IPlatformPathsPort>,
}

/// Registered operating-system platform-paths member pairing its validated [`PlatformPathsMemberDeclaration`] with a dynamically dispatchable [`IPlatformPathsPort`] handle (`SI-03`).
#[derive(Clone)]
pub struct PlatformPathsRegisteredMember {
    pub(super) declaration: PlatformPathsMemberDeclaration,
    pub(super) port: Arc<dyn IPlatformPathsPort>,
}

/// Fieldless constructor parameters for [`PlatformPathsCallDeps::from_empty`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct EmptyPlatformPathsCallDepsParams {}

/// Single-member wiring parameters for [`PlatformPathsCallDeps::from_single_member`] and [`PlatformPathsCallDeps::with_registered_member`].
#[derive(Clone)]
pub struct SinglePlatformPathsMemberDepsParams {
    /// Registered member inserted under `registered.member()`.
    pub registered: PlatformPathsRegisteredMember,
}

/// Boundary constructor parameters for [`PlatformPathsCallDeps::try_new`].
#[derive(Clone)]
pub struct PlatformPathsCallDepsConstructorParams {
    /// Candidate member map whose every `(map_key, registered)` entry must satisfy `registered.member() == *map_key`.
    pub members: PlatformPathsRegisteredMemberMap,
}

/// Family call collaborator container holding registered [`PlatformPathsRegisteredMember`] entries keyed strictly by [`PlatformPathsIdentifier`] (`SI-03@v2`).
///
/// # Examples
///
/// ```
/// // Covers: SI-03@v2, BRANCH-REGISTERED-MEMBER-CONSTRUCT-AND-INSPECT, BRANCH-CALL-DEPS-INFALLIBLE-WIRING, BRANCH-CALL-DEPS-TRY-NEW-VALID, BRANCH-CALL-DEPS-TRY-NEW-KEY-MISMATCH
/// // Contract: PlatformPathsCallDeps registers members keyed by their declared PlatformPathsIdentifier and try_new refuses misaligned map keys fail-closed.
/// // Arrange: a Linux member declaration paired with a unit-struct IPlatformPathsPort.
/// // Act: wire via from_single_member, inspect accessors, and call try_new with a misaligned Windows key.
/// // Assert: from_single_member exposes Linux in registered_identifiers() and len()==1, while try_new refuses the misaligned key with MemberDeclarationIdentifierMismatch.
/// use std::collections::{BTreeMap, BTreeSet};
/// use std::sync::Arc;
/// use boundary_wrappers::idempotency_primitives::ExecutionIdempotencyScopeKind;
/// use platform_paths_port::call::{
///     PlatformPathsCallDeps, PlatformPathsCallDepsConstructorParams, PlatformPathsCallDepsError,
///     PlatformPathsRegisteredMember, SinglePlatformPathsMemberDepsParams,
///     ValidatedPlatformPathsRegisteredMemberParams,
/// };
/// use platform_paths_port::declaration::{
///     HostArchitectureIdentifier, PathSyntaxKind, PlatformPathsIdentifier,
///     PlatformPathsMemberDeclaration, PrincipalPermissionScope, StoreRootPathByteLimit,
///     ValidatedPlatformPathsMemberDeclarationParams,
/// };
/// use platform_paths_port::error::{
///     PlatformPathsDisposition, PlatformPathsError, PlatformPathsFailedCapability,
///     PlatformPathsFailureContext, PlatformPathsRecoveryAction, PlatformPathsRefusalDetail,
///     RefusalDetailErrorParams,
/// };
/// use platform_paths_port::port::{
///     IPlatformPathsPort, PlatformPathsCallFuture, PlatformPathsPortParams,
///     PlatformPathsPortPayload,
/// };
/// use protocol_products::deployment_identity::PrincipalIdFormDescriptor;
///
/// struct StubDocPort;
/// impl IPlatformPathsPort for StubDocPort {
///     fn discover<'a>(
///         &'a self,
///         _params: PlatformPathsPortParams,
///         _payload: PlatformPathsPortPayload,
///     ) -> PlatformPathsCallFuture<'a> {
///         Box::pin(std::future::ready(Err(
///             PlatformPathsError::from_refusal_detail(RefusalDetailErrorParams {
///                 disposition: PlatformPathsDisposition::ValueRefusal,
///                 context: PlatformPathsFailureContext {
///                     execution_key: None,
///                     member: Some(PlatformPathsIdentifier::Linux),
///                     principal_form: None,
///                     store_root: None,
///                     failed_capability:
///                         PlatformPathsFailedCapability::OsDirectoryDiscoveryBoundary,
///                     recovery_action: PlatformPathsRecoveryAction::RetryDiscoveryOrRunRepair,
///                 },
///                 detail: PlatformPathsRefusalDetail::LiveLeaseConflict,
///             }),
///         )))
///     }
/// }
///
/// // Arrange
/// let declaration = PlatformPathsMemberDeclaration::from_validated(
///     ValidatedPlatformPathsMemberDeclarationParams {
///         member: PlatformPathsIdentifier::Linux,
///         path_syntax: PathSyntaxKind::PosixAbsolute,
///         primary_principal_form: PrincipalIdFormDescriptor::EvmBytes20,
///         additional_principal_forms: BTreeSet::new(),
///         primary_architecture: HostArchitectureIdentifier::X86_64,
///         additional_architectures: BTreeSet::new(),
///         primary_permission_scope: PrincipalPermissionScope::HolderUserExclusive,
///         additional_permission_scopes: BTreeSet::new(),
///         max_supported_path_bytes: StoreRootPathByteLimit::max_limit(),
///         primary_execution_scope: ExecutionIdempotencyScopeKind::StageExecution,
///         additional_execution_scopes: BTreeSet::new(),
///         retryable_transient_failures: BTreeSet::new(),
///     },
/// );
/// let registered = PlatformPathsRegisteredMember::from_validated(
///     ValidatedPlatformPathsRegisteredMemberParams {
///         declaration,
///         port: Arc::new(StubDocPort),
///     },
/// );
///
/// // Act
/// let deps = PlatformPathsCallDeps::from_single_member(SinglePlatformPathsMemberDepsParams {
///     registered: registered.clone(),
/// });
/// let mut misaligned = BTreeMap::new();
/// misaligned.insert(PlatformPathsIdentifier::Windows, registered);
/// let mismatch = PlatformPathsCallDeps::try_new(PlatformPathsCallDepsConstructorParams {
///     members: misaligned,
/// });
///
/// // Assert
/// assert_eq!(deps.len(), 1_usize);
/// assert!(!deps.is_empty());
/// assert!(deps.get_member(PlatformPathsIdentifier::Linux).is_some());
/// assert_eq!(
///     mismatch.err(),
///     Some(PlatformPathsCallDepsError::MemberDeclarationIdentifierMismatch {
///         map_key: PlatformPathsIdentifier::Windows,
///         declared_member: PlatformPathsIdentifier::Linux,
///     })
/// );
/// ```
#[derive(Clone)]
pub struct PlatformPathsCallDeps {
    pub(super) members: PlatformPathsRegisteredMemberMap,
}

/// Secret-free, uniquely owned validation error returned by [`PlatformPathsCallDeps::try_new`] (`Send + Sync + 'static`, zero `Arc`/`Rc`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PlatformPathsCallDepsError {
    /// A map entry keyed under `map_key` carried a registered member whose declaration declared `declared_member`.
    MemberDeclarationIdentifierMismatch {
        /// Map key under which the mismatched member was inserted.
        map_key: PlatformPathsIdentifier,
        /// Actual [`PlatformPathsIdentifier`] declared by the registered member.
        declared_member: PlatformPathsIdentifier,
    },
}

/// Trusted configuration `params` slot passed to [`super::call_platform_paths`] (`SI-03`, `SI-05`, `ST-02`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PlatformPathsCallParams {
    /// Selected operating-system platform-paths family member identifier.
    pub identifier: PlatformPathsIdentifier,
    /// Stage plan parameters fixing target path syntax, host architecture, permission scope, and path-byte ceiling.
    pub plan_parameters: PlatformPathsPlanParameters,
}

/// Per-call `payload` slot passed to [`super::call_platform_paths`] (`SI-03`, `SI-05`, `ST-02`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PlatformPathsCallPayload {
    /// Narrowed non-`SagaRun` stage execution idempotency key.
    pub execution_key: ExecutionStageIdempotencyKey,
    /// Closed invocation envelope admitting fresh read-only discovery alone.
    pub envelope: PlatformPathsInvocationEnvelope,
}
