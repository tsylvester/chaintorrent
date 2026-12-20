//! Platform-paths operating-system target and store-root slot form acceptance function for pre-run fold and pre-decode receipt checking over [`crate::declaration`], [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`boundary_wrappers::idempotency_primitives`], and [`protocol_products::deployment_identity`].
//!
//! This family-acceptance folder owns the single pure, deterministic descriptor-level acceptance function for `platform-paths-port`, invoked both by `plan-orchestrator` during pre-construction DAG fold admission (`IC-05`) and by `platform-paths-port` call/adapter entrypoints on receipt before any product receipt decoding or host operating-system lookup:
//! - Member-independent evaluation and further-member isolation:
//!   - Every check reads `PlatformPathsMemberDeclaration`, `PlatformPathsPlanParameters`, and `PlatformPathsInputForms` from [`crate::declaration`] without matching over `PlatformPathsIdentifier` (`linux`, `macos`, `windows`), so introducing a further operating-system adapter member requires zero edits to acceptance.
//! - Descriptor-level vs. payload-level `ST-02` non-coincidence rationale:
//!   - Form descriptors compute exclusively from static declarations, stage plan parameters, and upstream slot descriptors without reading runtime filesystem path strings, so acceptance enforces uniform `PathSyntaxKind`, `PrincipalPermissionScope`, and bounded `StoreRootPathByteLimit` across all six distinct `StoreRootKind` output slots (`Config`, `PlaintextCas`, `CiphertextStore`, `JobStore`, `LogsAndMetrics`, `Temporary`) with complete `OutputFieldInheritance` attribution, while runtime adapters enforce decoded path string non-coincidence as a post-decode `ValueRefusal` (`ST-02`).
//! - Upstream boundary-wrapper and product-descriptor invariants:
//!   - Stage execution scope is admitted via `ExecutionIdempotencyScopeKind` from [`boundary_wrappers::idempotency_primitives`] against `PlatformPathsMemberDeclaration::admitted_execution_scopes`.
//!   - Holder-principal input and output slot bindings carry `PrincipalIdFormDescriptor` from [`protocol_products::deployment_identity`] so every discovered store-root directory set binds to an admitted principal form (`SI-05`).
//!   - Because `platform-paths-port` is a non-irreversible read-only host-boundary discovery family, acceptance inputs, computed `PlatformPathsOutputForms`, and `PlatformPathsCompositionRefusal` carry strictly non-secret, multi-use descriptor metadata with zero secret-material custody from [`boundary_wrappers::secret_wrapper`] and zero move-only single-use custody or pre-effect recovery from [`boundary_wrappers::single_use_wrapper`].
//!
//! Requirements:
//! - `IC-05`
//! - `SI-03`
//! - `SI-05`
//! - `ST-02`
//!
//! Architectural surface and owned types:
//! - Trusted four-slot standalone acceptance input structs (zero production `Default` derives):
//!   - `PlatformPathsAcceptanceDeps` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; fieldless `pub struct PlatformPathsAcceptanceDeps {}`) supplying the mandatory `deps` slot with zero collaborator handles because acceptance is a pure descriptor check calling no external port or inner family.
//!   - `PlatformPathsAcceptanceParams` (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`) holding `pub declaration: PlatformPathsMemberDeclaration` and `pub plan_parameters: PlatformPathsPlanParameters` from [`crate::declaration`].
//!   - `PlatformPathsAcceptancePayload` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`) holding `pub execution_scope: ExecutionIdempotencyScopeKind` from [`boundary_wrappers::idempotency_primitives`] and `pub input_forms: PlatformPathsInputForms` from [`crate::declaration`] (pairing `holder_principal: PrincipalIdFormDescriptor` from [`protocol_products::deployment_identity`] with `host_target: HostTargetFormDescriptor`).
//! - Distinct pre-run and pre-decode composition refusal `PlatformPathsCompositionRefusal` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`, zero `Arc`/`Rc`, zero raw secret bytes, distinct from `PlatformPathsDeclarationError` and runtime `PlatformPathsError`):
//!   - Execution-scope and holder-principal variants: `UnadmittedExecutionScope { member: PlatformPathsIdentifier, execution_scope: ExecutionIdempotencyScopeKind }` and `UnsupportedHolderPrincipalForm { member: PlatformPathsIdentifier, principal_form: PrincipalIdFormDescriptor }`.
//!   - Path-syntax variants (`PlatformPathsSlotRelation::HostTargetPathSyntaxMatchesMember`, `SI-03`): `PlanPathSyntaxMismatch { member: PlatformPathsIdentifier, declared_path_syntax: PathSyntaxKind, planned_path_syntax: PathSyntaxKind }` and `HostTargetPathSyntaxMismatch { member: PlatformPathsIdentifier, expected_path_syntax: PathSyntaxKind, received_path_syntax: PathSyntaxKind }`.
//!   - Host-architecture variants (`PlatformPathsSlotRelation::HostArchitectureSupportedByMember`, `SI-03`): `UnsupportedPlanArchitecture { member: PlatformPathsIdentifier, planned_architecture: HostArchitectureIdentifier }`, `UnsupportedHostTargetArchitecture { member: PlatformPathsIdentifier, received_architecture: HostArchitectureIdentifier }`, and `HostTargetArchitectureMismatch { member: PlatformPathsIdentifier, planned_architecture: HostArchitectureIdentifier, received_architecture: HostArchitectureIdentifier }`.
//!   - Principal-permission-scope variants (`PlatformPathsSlotRelation::PermissionScopeEnforcedAcrossAllSixRoots`, `SI-05`): `UnsupportedPlanPermissionScope { member: PlatformPathsIdentifier, planned_permission_scope: PrincipalPermissionScope }`, `UnsupportedHostTargetPermissionScope { member: PlatformPathsIdentifier, received_permission_scope: PrincipalPermissionScope }`, and `HostTargetPermissionScopeMismatch { member: PlatformPathsIdentifier, planned_permission_scope: PrincipalPermissionScope, received_permission_scope: PrincipalPermissionScope }`.
//!   - Store-root path-byte ceiling variant (`ST-02`): `PathByteLimitExceedsMemberMaximum { member: PlatformPathsIdentifier, requested_limit: StoreRootPathByteLimit, member_max_limit: StoreRootPathByteLimit }`.
//!   - Total `const fn` attribution accessors: `const fn member(&self) -> PlatformPathsIdentifier`, `const fn failed_slot(&self) -> Option<PlatformPathsSlot>` (attributing input-slot refusals to `HolderPrincipal` or `HostTarget` for receipt-form refusal mapping and returning `None` on stage/plan-parameter refusals), and `const fn violated_relation(&self) -> Option<PlatformPathsSlotRelation>`.
//! - Direct acceptance signature and function (zero per-function return wrapper):
//!   - `PlatformPathsAcceptanceReturn = Result<PlatformPathsOutputForms, PlatformPathsCompositionRefusal>`.
//!   - `PlatformPathsAcceptanceFn = fn(&PlatformPathsAcceptanceDeps, PlatformPathsAcceptanceParams, PlatformPathsAcceptancePayload) -> PlatformPathsAcceptanceReturn`.
//!   - `accept_platform_paths(deps: &PlatformPathsAcceptanceDeps, params: PlatformPathsAcceptanceParams, payload: PlatformPathsAcceptancePayload) -> PlatformPathsAcceptanceReturn`.
//! - `#[cfg(any(test, feature = "test-support"))]` builders and function mock (with `#[derive(Default)]` `*Overrides` structs for owned structs and zero enum builders on `PlatformPathsCompositionRefusal`):
//!   - `PlatformPathsAcceptanceDepsOverrides` and `build_platform_paths_acceptance_deps`.
//!   - `PlatformPathsAcceptanceParamsOverrides` and `build_platform_paths_acceptance_params` (composing mutually compatible defaults from [`crate::declaration`] builders).
//!   - `PlatformPathsAcceptancePayloadOverrides` and `build_platform_paths_acceptance_payload` (defaulting to an admitted `ExecutionIdempotencyScopeKind` and matching `PlatformPathsInputForms` so built defaults succeed under `accept_platform_paths`).
//!   - `mock_accept_platform_paths` implementing `PlatformPathsAcceptanceFn` with identical signature and zero extra parameters or call-recording state, returning `Ok(build_platform_paths_output_forms(Default::default()))`.
//!
//! Branches (`accept_platform_paths`):
//! - `BRANCH-ACCEPT-UNADMITTED-EXECUTION-SCOPE`: Condition: `!params.declaration.admitted_execution_scopes().contains(&payload.execution_scope)`.
//!   Decision: checks membership in `params.declaration.admitted_execution_scopes()` and refuses invoking the platform-paths member in an execution scope its static declaration does not admit (`IC-05`).
//!   Dependency: `PlatformPathsMemberDeclaration::admitted_execution_scopes` and `PlatformPathsMemberDeclaration::member`.
//!   Outcome: returns `Err(PlatformPathsCompositionRefusal::UnadmittedExecutionScope { member: params.declaration.member(), execution_scope: payload.execution_scope })`.
//! - `BRANCH-ACCEPT-UNSUPPORTED-HOLDER-PRINCIPAL-FORM`: Condition: `payload.execution_scope` is admitted by `params.declaration`, and `!params.declaration.accepted_principal_forms().contains(&payload.input_forms.holder_principal)`.
//!   Decision: checks membership in `params.declaration.accepted_principal_forms()` and refuses an unaccepted `PrincipalIdFormDescriptor` on the `HolderPrincipal` input slot before receipt decoding or host lookup (`IC-05`, `SI-05`).
//!   Dependency: `PlatformPathsMemberDeclaration::accepted_principal_forms` and `PlatformPathsMemberDeclaration::member`.
//!   Outcome: returns `Err(PlatformPathsCompositionRefusal::UnsupportedHolderPrincipalForm { member: params.declaration.member(), principal_form: payload.input_forms.holder_principal })`.
//! - `BRANCH-ACCEPT-PLAN-PATH-SYNTAX-MISMATCH`: Condition: execution scope and `holder_principal` form are admitted, and `params.plan_parameters.target_path_syntax() != params.declaration.path_syntax()`.
//!   Decision: compares `params.plan_parameters.target_path_syntax()` against `params.declaration.path_syntax()` without matching on `PlatformPathsIdentifier` and refuses plans pairing a member declaration with a mismatched `PathSyntaxKind` (`IC-05`, `SI-03`).
//!   Dependency: `PlatformPathsPlanParameters::target_path_syntax`, `PlatformPathsMemberDeclaration::path_syntax`, and `PlatformPathsMemberDeclaration::member`.
//!   Outcome: returns `Err(PlatformPathsCompositionRefusal::PlanPathSyntaxMismatch { member: params.declaration.member(), declared_path_syntax: params.declaration.path_syntax(), planned_path_syntax: params.plan_parameters.target_path_syntax() })`.
//! - `BRANCH-ACCEPT-HOST-TARGET-PATH-SYNTAX-MISMATCH`: Condition: prior checks pass (`params.plan_parameters.target_path_syntax() == params.declaration.path_syntax()`), and `payload.input_forms.host_target.path_syntax() != params.declaration.path_syntax()`.
//!   Decision: enforces `PlatformPathsSlotRelation::HostTargetPathSyntaxMatchesMember` by comparing `payload.input_forms.host_target.path_syntax()` against `params.declaration.path_syntax()` (`IC-05`, `SI-03`).
//!   Dependency: `HostTargetFormDescriptor::path_syntax`, `PlatformPathsMemberDeclaration::path_syntax`, and `PlatformPathsMemberDeclaration::member`.
//!   Outcome: returns `Err(PlatformPathsCompositionRefusal::HostTargetPathSyntaxMismatch { member: params.declaration.member(), expected_path_syntax: params.declaration.path_syntax(), received_path_syntax: payload.input_forms.host_target.path_syntax() })`.
//! - `BRANCH-ACCEPT-UNSUPPORTED-PLAN-ARCHITECTURE`: Condition: prior checks pass, and `!params.declaration.supported_architectures().contains(&params.plan_parameters.target_architecture())`.
//!   Decision: checks membership in `params.declaration.supported_architectures()` and refuses a planned `HostArchitectureIdentifier` unsupported by the selected member declaration (`IC-05`, `SI-03`).
//!   Dependency: `PlatformPathsMemberDeclaration::supported_architectures`, `PlatformPathsPlanParameters::target_architecture`, and `PlatformPathsMemberDeclaration::member`.
//!   Outcome: returns `Err(PlatformPathsCompositionRefusal::UnsupportedPlanArchitecture { member: params.declaration.member(), planned_architecture: params.plan_parameters.target_architecture() })`.
//! - `BRANCH-ACCEPT-UNSUPPORTED-HOST-TARGET-ARCHITECTURE`: Condition: prior checks pass, and `!params.declaration.supported_architectures().contains(&payload.input_forms.host_target.architecture())`.
//!   Decision: enforces `PlatformPathsSlotRelation::HostArchitectureSupportedByMember` on the `HostTarget` input slot against `params.declaration.supported_architectures()` (`IC-05`, `SI-03`).
//!   Dependency: `HostTargetFormDescriptor::architecture`, `PlatformPathsMemberDeclaration::supported_architectures`, and `PlatformPathsMemberDeclaration::member`.
//!   Outcome: returns `Err(PlatformPathsCompositionRefusal::UnsupportedHostTargetArchitecture { member: params.declaration.member(), received_architecture: payload.input_forms.host_target.architecture() })`.
//! - `BRANCH-ACCEPT-HOST-TARGET-ARCHITECTURE-MISMATCH`: Condition: prior checks pass (both planned and `HostTarget` architectures are supported by `params.declaration`), and `payload.input_forms.host_target.architecture() != params.plan_parameters.target_architecture()`.
//!   Decision: compares `payload.input_forms.host_target.architecture()` against `params.plan_parameters.target_architecture()` and refuses architecture disagreement between stage plan parameters and the `HostTarget` input descriptor (`IC-05`, `SI-03`).
//!   Dependency: `HostTargetFormDescriptor::architecture`, `PlatformPathsPlanParameters::target_architecture`, and `PlatformPathsMemberDeclaration::member`.
//!   Outcome: returns `Err(PlatformPathsCompositionRefusal::HostTargetArchitectureMismatch { member: params.declaration.member(), planned_architecture: params.plan_parameters.target_architecture(), received_architecture: payload.input_forms.host_target.architecture() })`.
//! - `BRANCH-ACCEPT-UNSUPPORTED-PLAN-PERMISSION-SCOPE`: Condition: prior checks pass, and `!params.declaration.supported_permission_scopes().contains(&params.plan_parameters.permission_scope())`.
//!   Decision: checks membership in `params.declaration.supported_permission_scopes()` and refuses a planned `PrincipalPermissionScope` unsupported by the member declaration (`IC-05`, `SI-05`).
//!   Dependency: `PlatformPathsMemberDeclaration::supported_permission_scopes`, `PlatformPathsPlanParameters::permission_scope`, and `PlatformPathsMemberDeclaration::member`.
//!   Outcome: returns `Err(PlatformPathsCompositionRefusal::UnsupportedPlanPermissionScope { member: params.declaration.member(), planned_permission_scope: params.plan_parameters.permission_scope() })`.
//! - `BRANCH-ACCEPT-UNSUPPORTED-HOST-TARGET-PERMISSION-SCOPE`: Condition: prior checks pass, and `!params.declaration.supported_permission_scopes().contains(&payload.input_forms.host_target.permission_scope())`.
//!   Decision: enforces `PlatformPathsSlotRelation::PermissionScopeEnforcedAcrossAllSixRoots` on the `HostTarget` input slot against `params.declaration.supported_permission_scopes()` (`IC-05`, `SI-05`).
//!   Dependency: `HostTargetFormDescriptor::permission_scope`, `PlatformPathsMemberDeclaration::supported_permission_scopes`, and `PlatformPathsMemberDeclaration::member`.
//!   Outcome: returns `Err(PlatformPathsCompositionRefusal::UnsupportedHostTargetPermissionScope { member: params.declaration.member(), received_permission_scope: payload.input_forms.host_target.permission_scope() })`.
//! - `BRANCH-ACCEPT-HOST-TARGET-PERMISSION-SCOPE-MISMATCH`: Condition: prior checks pass (both planned and `HostTarget` permission scopes are supported by `params.declaration`), and `payload.input_forms.host_target.permission_scope() != params.plan_parameters.permission_scope()`.
//!   Decision: compares `payload.input_forms.host_target.permission_scope()` against `params.plan_parameters.permission_scope()` so the `PrincipalPermissionScope` inherited from `HostTarget` across all six `ST-02` store-root outputs agrees with stage plan parameters (`IC-05`, `SI-05`).
//!   Dependency: `HostTargetFormDescriptor::permission_scope`, `PlatformPathsPlanParameters::permission_scope`, and `PlatformPathsMemberDeclaration::member`.
//!   Outcome: returns `Err(PlatformPathsCompositionRefusal::HostTargetPermissionScopeMismatch { member: params.declaration.member(), planned_permission_scope: params.plan_parameters.permission_scope(), received_permission_scope: payload.input_forms.host_target.permission_scope() })`.
//! - `BRANCH-ACCEPT-PATH-BYTE-LIMIT-EXCEEDS-MEMBER-MAXIMUM`: Condition: prior checks pass, and `params.plan_parameters.path_byte_limit() > params.declaration.max_supported_path_bytes()`.
//!   Decision: compares validated `StoreRootPathByteLimit` bounds via `Ord` and refuses any stage requesting a store-root path-byte ceiling exceeding `params.declaration.max_supported_path_bytes()` (`IC-05`, `ST-02`).
//!   Dependency: `PlatformPathsPlanParameters::path_byte_limit`, `PlatformPathsMemberDeclaration::max_supported_path_bytes`, and `PlatformPathsMemberDeclaration::member`.
//!   Outcome: returns `Err(PlatformPathsCompositionRefusal::PathByteLimitExceedsMemberMaximum { member: params.declaration.member(), requested_limit: params.plan_parameters.path_byte_limit(), member_max_limit: params.declaration.max_supported_path_bytes() })`.
//! - `BRANCH-ACCEPT-VALID-COMPUTE-SIX-STORE-ROOT-OUTPUT-FORMS`: Condition: execution scope and `holder_principal` form are admitted by `params.declaration`, `params.plan_parameters` and `payload.input_forms.host_target` match `params.declaration` on `PathSyntaxKind`, `HostArchitectureIdentifier`, and `PrincipalPermissionScope`, and `params.plan_parameters.path_byte_limit() <= params.declaration.max_supported_path_bytes()`.
//!   Decision: derives the uniform `StoreRootSlotSpec` via `params.plan_parameters.to_store_root_slot_spec()` and constructs `PlatformPathsOutputForms` covering all six distinct `ST-02` `StoreRootKind::ALL` output descriptors (`Config`, `PlaintextCas`, `CiphertextStore`, `JobStore`, `LogsAndMetrics`, `Temporary`) and complete `OutputFieldInheritance` attribution (`IC-05`, `SI-03`, `SI-05`, `ST-02`).
//!   Dependency: `PlatformPathsPlanParameters::to_store_root_slot_spec` and `PlatformPathsOutputForms::from_uniform_slot_spec`.
//!   Outcome: returns `Ok(PlatformPathsOutputForms)` binding `holder_principal` to `payload.input_forms.holder_principal`, assigning the admitted `StoreRootSlotSpec` uniformly across all six `StoreRootFormDescriptor` slots, and attaching `OutputFieldInheritance::all_store_root_inheritances()`.
//!
//! Branches (`PlatformPathsCompositionRefusal::member`):
//! - `BRANCH-REFUSAL-MEMBER`: Condition: `self` is any variant of `PlatformPathsCompositionRefusal`.
//!   Decision: exhaustive `match` over all variants extracts the refusing `PlatformPathsIdentifier` with zero wildcard arms.
//!   Dependency: none.
//!   Outcome: returns the variant's `PlatformPathsIdentifier`.
//!
//! Branches (`PlatformPathsCompositionRefusal::failed_slot`):
//! - `BRANCH-REFUSAL-FAILED-SLOT-HOLDER-PRINCIPAL`: Condition: `self` is `UnsupportedHolderPrincipalForm`.
//!   Decision: exhaustive `match` attributes the refusal to the `HolderPrincipal` input slot for pre-decode receipt-form refusal mapping.
//!   Dependency: none.
//!   Outcome: returns `Some(PlatformPathsSlot::Input(PlatformPathsInputSlot::HolderPrincipal))`.
//! - `BRANCH-REFUSAL-FAILED-SLOT-HOST-TARGET`: Condition: `self` is `HostTargetPathSyntaxMismatch`, `UnsupportedHostTargetArchitecture`, `HostTargetArchitectureMismatch`, `UnsupportedHostTargetPermissionScope`, or `HostTargetPermissionScopeMismatch`.
//!   Decision: exhaustive `match` attributes the refusal to the `HostTarget` input slot for pre-decode receipt-form refusal mapping.
//!   Dependency: none.
//!   Outcome: returns `Some(PlatformPathsSlot::Input(PlatformPathsInputSlot::HostTarget))`.
//! - `BRANCH-REFUSAL-FAILED-SLOT-NONE`: Condition: `self` is `UnadmittedExecutionScope`, `PlanPathSyntaxMismatch`, `UnsupportedPlanArchitecture`, `UnsupportedPlanPermissionScope`, or `PathByteLimitExceedsMemberMaximum`.
//!   Decision: exhaustive `match` classifies stage execution-scope and plan-parameter-to-declaration mismatches as non-slot-specific composition refusals.
//!   Dependency: none.
//!   Outcome: returns `None`.
//!
//! Branches (`PlatformPathsCompositionRefusal::violated_relation`):
//! - `BRANCH-REFUSAL-RELATION-PATH-SYNTAX`: Condition: `self` is `PlanPathSyntaxMismatch` or `HostTargetPathSyntaxMismatch`.
//!   Decision: exhaustive `match` attributes the refusal to `PlatformPathsSlotRelation::HostTargetPathSyntaxMatchesMember` (`SI-03`).
//!   Dependency: none.
//!   Outcome: returns `Some(PlatformPathsSlotRelation::HostTargetPathSyntaxMatchesMember)`.
//! - `BRANCH-REFUSAL-RELATION-ARCHITECTURE`: Condition: `self` is `UnsupportedPlanArchitecture`, `UnsupportedHostTargetArchitecture`, or `HostTargetArchitectureMismatch`.
//!   Decision: exhaustive `match` attributes the refusal to `PlatformPathsSlotRelation::HostArchitectureSupportedByMember` (`SI-03`).
//!   Dependency: none.
//!   Outcome: returns `Some(PlatformPathsSlotRelation::HostArchitectureSupportedByMember)`.
//! - `BRANCH-REFUSAL-RELATION-PERMISSION-SCOPE`: Condition: `self` is `UnsupportedPlanPermissionScope`, `UnsupportedHostTargetPermissionScope`, or `HostTargetPermissionScopeMismatch`.
//!   Decision: exhaustive `match` attributes the refusal to `PlatformPathsSlotRelation::PermissionScopeEnforcedAcrossAllSixRoots` (`SI-05`).
//!   Dependency: none.
//!   Outcome: returns `Some(PlatformPathsSlotRelation::PermissionScopeEnforcedAcrossAllSixRoots)`.
//! - `BRANCH-REFUSAL-RELATION-NONE`: Condition: `self` is `UnadmittedExecutionScope`, `UnsupportedHolderPrincipalForm`, or `PathByteLimitExceedsMemberMaximum`.
//!   Decision: exhaustive `match` classifies execution-scope, single-slot holder-principal, and path-byte-ceiling refusals as having no violated cross-slot relation.
//!   Dependency: none.
//!   Outcome: returns `None`.
//!
//! Branches (`PlatformPathsCompositionRefusal::fmt` and `std::error::Error::source`):
//! - `BRANCH-REFUSAL-DISPLAY-AND-SOURCE`: Condition: any `PlatformPathsCompositionRefusal` variant is formatted via `std::fmt::Display` or queried via `std::error::Error::source`.
//!   Decision: exhaustive `match` formats a non-empty, secret-free diagnostic message using canonical `name()` spellings (`PlatformPathsIdentifier::name`, `ExecutionIdempotencyScopeKind::name`, `PrincipalIdFormDescriptor::name`, `PathSyntaxKind::name`, `HostArchitectureIdentifier::name`, `PrincipalPermissionScope::name`) and `StoreRootPathByteLimit::as_u16` without `Debug` formatting, and `Error::source` returns `None` because every variant is a local leaf composition refusal.
//!   Dependency: `PlatformPathsIdentifier::name`, `ExecutionIdempotencyScopeKind::name`, `PrincipalIdFormDescriptor::name`, `PathSyntaxKind::name`, `HostArchitectureIdentifier::name`, `PrincipalPermissionScope::name`, and `StoreRootPathByteLimit::as_u16`.
//!   Outcome: writes non-empty secret-free `Display` output and returns `None` from `Error::source`.

mod interface;
#[cfg(any(test, feature = "test-support"))]
mod mock;
mod refusal;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_refusals;

use crate::declaration::{PlatformPathsOutputForms, UniformOutputFormsParams};

pub use self::interface::{
    PlatformPathsAcceptanceDeps, PlatformPathsAcceptanceFn, PlatformPathsAcceptanceParams,
    PlatformPathsAcceptancePayload, PlatformPathsAcceptanceReturn, PlatformPathsCompositionRefusal,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock::{
    PlatformPathsAcceptanceDepsOverrides, PlatformPathsAcceptanceParamsOverrides,
    PlatformPathsAcceptancePayloadOverrides, build_platform_paths_acceptance_deps,
    build_platform_paths_acceptance_params, build_platform_paths_acceptance_payload,
    mock_accept_platform_paths,
};

/// Evaluates static `platform-paths-port` stage acceptance without matching over `PlatformPathsIdentifier`, returning uniform six-root [`PlatformPathsOutputForms`] or a distinct [`PlatformPathsCompositionRefusal`].
///
/// # Examples
///
/// ```
/// // Covers: IC-05, SI-03, SI-05, ST-02, BRANCH-ACCEPT-VALID-COMPUTE-SIX-STORE-ROOT-OUTPUT-FORMS
/// // Contract: accept_platform_paths admits compatible execution scope, holder principal, path syntax, architecture, permission scope, and path-byte ceiling, deriving all six uniform ST-02 store-root output descriptors and 18 inheritance entries.
/// // Arrange: a Linux POSIX x86_64 HolderUserExclusive declaration, matching 512-byte plan parameters, and matching EvmBytes20 StageExecution payload.
/// // Act: invoke accept_platform_paths.
/// // Assert: returns Ok(PlatformPathsOutputForms) binding EvmBytes20 across all 6 ST-02 store roots with 512-byte PosixAbsolute HolderUserExclusive slot specs and all 18 OutputFieldInheritance entries.
/// use std::collections::BTreeSet;
///
/// use boundary_wrappers::idempotency_primitives::ExecutionIdempotencyScopeKind;
/// use platform_paths_port::acceptance::{
///     PlatformPathsAcceptanceDeps, PlatformPathsAcceptanceParams, PlatformPathsAcceptancePayload,
///     PlatformPathsCompositionRefusal, accept_platform_paths,
/// };
/// use platform_paths_port::declaration::{
///     HostArchitectureIdentifier, HostTargetFormDescriptor, HostTargetSpec,
///     OutputFieldInheritance, PathSyntaxKind, PlatformPathsIdentifier, PlatformPathsInputForms,
///     PlatformPathsMemberDeclaration, PlatformPathsPlanParameters,
///     PlatformPathsPlanParametersConstructorParams, PrincipalPermissionScope,
///     ST02_STORE_ROOT_COUNT, StoreRootKind, StoreRootPathByteLimit,
///     ValidatedPlatformPathsMemberDeclarationParams,
/// };
/// use protocol_products::deployment_identity::PrincipalIdFormDescriptor;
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
/// let plan_parameters = PlatformPathsPlanParameters::try_new(
///     PlatformPathsPlanParametersConstructorParams {
///         target_path_syntax: PathSyntaxKind::PosixAbsolute,
///         target_architecture: HostArchitectureIdentifier::X86_64,
///         permission_scope: PrincipalPermissionScope::HolderUserExclusive,
///         max_path_bytes: 512,
///     },
/// )
/// .unwrap();
/// let deps = PlatformPathsAcceptanceDeps {};
///
/// // Act
/// let output_forms = accept_platform_paths(
///     &deps,
///     PlatformPathsAcceptanceParams {
///         declaration,
///         plan_parameters,
///     },
///     PlatformPathsAcceptancePayload {
///         execution_scope: ExecutionIdempotencyScopeKind::StageExecution,
///         input_forms: PlatformPathsInputForms {
///             holder_principal: PrincipalIdFormDescriptor::EvmBytes20,
///             host_target: HostTargetFormDescriptor::PosixAbsolute(HostTargetSpec {
///                 architecture: HostArchitectureIdentifier::X86_64,
///                 permission_scope: PrincipalPermissionScope::HolderUserExclusive,
///             }),
///         },
///     },
/// )?;
///
/// // Assert
/// assert_eq!(
///     output_forms.holder_principal(),
///     PrincipalIdFormDescriptor::EvmBytes20
/// );
/// assert_eq!(output_forms.store_roots().len(), ST02_STORE_ROOT_COUNT);
/// assert_eq!(
///     output_forms.store_root(StoreRootKind::Temporary).path_syntax(),
///     PathSyntaxKind::PosixAbsolute
/// );
/// assert_eq!(
///     output_forms
///         .store_root(StoreRootKind::Temporary)
///         .permission_scope(),
///     PrincipalPermissionScope::HolderUserExclusive
/// );
/// assert_eq!(
///     output_forms
///         .store_root(StoreRootKind::Temporary)
///         .max_path_bytes(),
///     512
/// );
/// assert_eq!(
///     output_forms.inheritance(),
///     &OutputFieldInheritance::all_store_root_inheritances()
/// );
/// Ok::<(), PlatformPathsCompositionRefusal>(())
/// ```
pub fn accept_platform_paths(
    deps: &PlatformPathsAcceptanceDeps,
    params: PlatformPathsAcceptanceParams,
    payload: PlatformPathsAcceptancePayload,
) -> PlatformPathsAcceptanceReturn {
    let PlatformPathsAcceptanceDeps {} = *deps;
    let member = params.declaration.member();

    if !params
        .declaration
        .admitted_execution_scopes()
        .contains(&payload.execution_scope)
    {
        return Err(PlatformPathsCompositionRefusal::UnadmittedExecutionScope {
            member,
            execution_scope: payload.execution_scope,
        });
    }

    if !params
        .declaration
        .accepted_principal_forms()
        .contains(&payload.input_forms.holder_principal)
    {
        return Err(
            PlatformPathsCompositionRefusal::UnsupportedHolderPrincipalForm {
                member,
                principal_form: payload.input_forms.holder_principal,
            },
        );
    }

    let declared_path_syntax = params.declaration.path_syntax();
    let planned_path_syntax = params.plan_parameters.target_path_syntax();
    if planned_path_syntax != declared_path_syntax {
        return Err(PlatformPathsCompositionRefusal::PlanPathSyntaxMismatch {
            member,
            declared_path_syntax,
            planned_path_syntax,
        });
    }

    let received_path_syntax = payload.input_forms.host_target.path_syntax();
    if received_path_syntax != declared_path_syntax {
        return Err(
            PlatformPathsCompositionRefusal::HostTargetPathSyntaxMismatch {
                member,
                expected_path_syntax: declared_path_syntax,
                received_path_syntax,
            },
        );
    }

    let planned_architecture = params.plan_parameters.target_architecture();
    if !params
        .declaration
        .supported_architectures()
        .contains(&planned_architecture)
    {
        return Err(
            PlatformPathsCompositionRefusal::UnsupportedPlanArchitecture {
                member,
                planned_architecture,
            },
        );
    }

    let received_architecture = payload.input_forms.host_target.architecture();
    if !params
        .declaration
        .supported_architectures()
        .contains(&received_architecture)
    {
        return Err(
            PlatformPathsCompositionRefusal::UnsupportedHostTargetArchitecture {
                member,
                received_architecture,
            },
        );
    }

    if received_architecture != planned_architecture {
        return Err(
            PlatformPathsCompositionRefusal::HostTargetArchitectureMismatch {
                member,
                planned_architecture,
                received_architecture,
            },
        );
    }

    let planned_permission_scope = params.plan_parameters.permission_scope();
    if !params
        .declaration
        .supported_permission_scopes()
        .contains(&planned_permission_scope)
    {
        return Err(
            PlatformPathsCompositionRefusal::UnsupportedPlanPermissionScope {
                member,
                planned_permission_scope,
            },
        );
    }

    let received_permission_scope = payload.input_forms.host_target.permission_scope();
    if !params
        .declaration
        .supported_permission_scopes()
        .contains(&received_permission_scope)
    {
        return Err(
            PlatformPathsCompositionRefusal::UnsupportedHostTargetPermissionScope {
                member,
                received_permission_scope,
            },
        );
    }

    if received_permission_scope != planned_permission_scope {
        return Err(
            PlatformPathsCompositionRefusal::HostTargetPermissionScopeMismatch {
                member,
                planned_permission_scope,
                received_permission_scope,
            },
        );
    }

    let requested_limit = params.plan_parameters.path_byte_limit();
    let member_max_limit = params.declaration.max_supported_path_bytes();
    if requested_limit > member_max_limit {
        return Err(
            PlatformPathsCompositionRefusal::PathByteLimitExceedsMemberMaximum {
                member,
                requested_limit,
                member_max_limit,
            },
        );
    }

    let slot_spec = params.plan_parameters.to_store_root_slot_spec();
    Ok(PlatformPathsOutputForms::from_uniform_slot_spec(
        UniformOutputFormsParams {
            holder_principal: payload.input_forms.holder_principal,
            slot_spec,
        },
    ))
}
