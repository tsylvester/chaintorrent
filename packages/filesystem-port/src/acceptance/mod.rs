//! Filesystem slot form, path-scope, principal-permission, and finality acceptance function over [`crate::declaration`], [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`boundary_wrappers::idempotency_primitives`], [`protocol_products::deployment_identity`], and [`protocol_products::merkle_commitment`].
//!
//! This folder owns the single deterministic family acceptance entrypoint for `filesystem-port`, shared between pre-run DAG fold admission (`plan-orchestrator`) and pre-decode runtime receipt validation (`filesystem-port` call and OS adapter implementations) with zero process-boundary I/O and zero concrete or vendor types.
//! Given a member's `FilesystemDeclaration`, a stage's `FilesystemStagePlanParams`, and the upstream or received slot form descriptors, `accept_filesystem_stage` verifies least-authority `FilesystemHolderScope` confinement (`SI-05`), operation and ceiling admission, operation-to-path and directory-permission posture compatibility (`SI-05`, `PR-04`), finality and post-crash repetition admission, memory-only secret exclusion, and exact cross-slot descriptor agreement before any receipt payload is decoded or any move-only single-use wrapper is committed, returning `FilesystemOutputFormDescriptor` or the distinct pre-run `FilesystemCompositionRefusal` directly with no per-function return wrapper.
//!
//! Requirements:
//! - `SI-05`
//! - `PR-04`
//!
//! Architectural surface and owned types:
//! - Standalone four-slot acceptance signature and input structs (omitting `Default` on all production types):
//!   - `AcceptFilesystemStageDeps` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`): fieldless dependency struct `pub struct AcceptFilesystemStageDeps;`, preserving the uniform standalone four-slot signature while holding zero handles because family acceptance is pure and invokes zero ports.
//!   - `AcceptFilesystemStageParams<'a>` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`): carries `pub declaration: &'a FilesystemDeclaration` and `pub plan_params: FilesystemStagePlanParams` from [`crate::declaration`], borrowing the member declaration without cloning its bounded `BTreeSet` admission sets on per-call receipt checks.
//!   - `AcceptFilesystemStagePayload` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`): carries the individual upstream-emitted or receipt-inspected slot form descriptors prior to receipt decoding:
//!     - `pub target_path_form: FilesystemPathFormDescriptor` (`TargetPath` slot from [`crate::declaration`]);
//!     - `pub principal_permission_form: PrincipalPermissionFormDescriptor` (`PrincipalPermission` slot from [`crate::declaration`]);
//!     - `pub atomic_write_form: Option<AtomicWriteFormDescriptor>` (`AtomicWritePayload` slot from [`crate::declaration`]);
//!     - `pub secret_payload_form: Option<SecretFormDescriptor>` (secret payload descriptor inspected from `SecretWrapper::form_descriptor` in [`boundary_wrappers::secret_wrapper`] without exposing raw secret bytes);
//!     - `pub single_use_input_form: Option<SingleUseFormDescriptor>` (`SingleUseToken` slot inspected by shared reference from `SingleUseWrapper::form_descriptor` in [`boundary_wrappers::single_use_wrapper`] without consuming the wrapper);
//!     - `pub merkle_root_form: Option<MerkleRootForm>` (`MerkleCommitmentRoot` slot inspected from `MerkleRootProduct::form` in [`protocol_products::merkle_commitment`] prior to `decode_receipt`);
//!     - `pub principal_id_form: Option<PrincipalIdFormDescriptor>` and `pub deployment_id_form: Option<DeploymentIdFormDescriptor>` (identity-partition descriptors inspected from `PrincipalId`, `DeploymentId`, or `SingleUseDeploymentId` in [`protocol_products::deployment_identity`]);
//!     - `pub execution_scope_kind: Option<IdempotencyScopeKind>` (optional stage, inner-call, finalizer, or compensation execution scope from `StageIdempotencyKey::scope_kind` in [`boundary_wrappers::idempotency_primitives`], left optional so pure slot-level fold checks without a bound execution scope and runtime receipt checks carrying a key scope share one acceptance function).
//! - Direct return alias, function-pointer alias, and acceptance entrypoint:
//!   - `AcceptFilesystemStageReturn`: `Result<FilesystemOutputFormDescriptor, FilesystemCompositionRefusal>`, returning the computed `FilesystemOutputFormDescriptor` (including slot inheritance provenance over `FilesystemInputSlot` and `OutputSlotCustodyMode`-aligned `FilesystemEffectDeclaration` from [`crate::declaration`]) or `FilesystemCompositionRefusal` directly with zero per-function wrapper structs.
//!   - `AcceptFilesystemStageFn`: `for<'a> fn(&AcceptFilesystemStageDeps, AcceptFilesystemStageParams<'a>, AcceptFilesystemStagePayload) -> AcceptFilesystemStageReturn`.
//!   - `pub fn accept_filesystem_stage(deps: &AcceptFilesystemStageDeps, params: AcceptFilesystemStageParams<'_>, payload: AcceptFilesystemStagePayload) -> AcceptFilesystemStageReturn`.
//! - Distinct pre-run and pre-decode composition refusal `FilesystemCompositionRefusal` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`, holding zero `Arc` or `Rc` handles, zero raw secret bytes, and zero shared prefix or suffix across all variants, kept separate from runtime `FilesystemError` so pre-fold composition failures never alias runtime port failures while still attributing offending input slots for receipt-time `ReceiptFormRefusal` mapping):
//!   - Member-declaration, ceiling, posture, and finality variants:
//!     - `HolderScopeMismatch { declared_scope: FilesystemHolderScope, requested_scope: FilesystemHolderScope }`;
//!     - `OperationNotAdmitted { member: FilesystemIdentifier, holder_scope: FilesystemHolderScope, requested_operation: FilesystemOperationKind }`;
//!     - `IoBytesExceedMemberCeiling { requested_max_io_bytes: u64, member_max_supported_io_bytes: u64 }`;
//!     - `DeadlineExceedsMemberCeiling { requested_deadline_millis: u64, member_max_supported_deadline_millis: u64 }`;
//!     - `IncompatiblePathFormForOperation { operation_kind: FilesystemOperationKind, path_form_kind: FilesystemPathFormKind }`;
//!     - `DirectoryOperationRequiresDirectoryPermission { actual_permission: PrincipalPermissionFormDescriptor }`;
//!     - `PathFormNotAdmitted { target_path_form: FilesystemPathFormDescriptor }`;
//!     - `PermissionFormNotAdmitted { permission_form: PrincipalPermissionFormDescriptor }`;
//!     - `AtomicWriteFormNotAdmitted { atomic_write_form: AtomicWriteFormDescriptor }`;
//!     - `SingleUseFormNotAdmitted { single_use_form: SingleUseFormDescriptor }`;
//!     - `FinalityNotAdmitted { finality: FilesystemFinalityDeclaration }`;
//!     - `NestedCompensableFinalityOnSagaLeg { operation_kind: FilesystemOperationKind }`;
//!     - `CrashRepetitionNotAdmitted { operation_kind: FilesystemOperationKind, policy: FilesystemCrashRepetitionPolicy }`.
//!   - Received-descriptor, secret-custody, cross-slot, and execution-scope variants:
//!     - `Declaration(FilesystemDeclarationError)` (carrying `FilesystemDeclarationError` from [`crate::declaration`] unchanged via `std::error::Error::source` when `payload.target_path_form.validate()` fails);
//!     - `TargetPathFormMismatch { expected: FilesystemPathFormDescriptor, received: FilesystemPathFormDescriptor }`;
//!     - `PrincipalIdFormMismatch { expected: Option<PrincipalIdFormDescriptor>, received: Option<PrincipalIdFormDescriptor> }`;
//!     - `DeploymentIdFormMismatch { expected: Option<DeploymentIdFormDescriptor>, received: Option<DeploymentIdFormDescriptor> }`;
//!     - `PrincipalPermissionFormMismatch { expected: PrincipalPermissionFormDescriptor, received: PrincipalPermissionFormDescriptor }`;
//!     - `MemoryOnlySecretPersistence { slot: FilesystemInputSlot, material_kind: SecretMaterialKind }`;
//!     - `AtomicWriteFormMismatch { expected: Option<AtomicWriteFormDescriptor>, received: Option<AtomicWriteFormDescriptor> }`;
//!     - `SecretPayloadFormMismatch { expected: Option<SecretFormDescriptor>, received: Option<SecretFormDescriptor> }`;
//!     - `SingleUseFormMismatch { expected: Option<SingleUseFormDescriptor>, received: Option<SingleUseFormDescriptor> }`;
//!     - `SingleUseDeploymentFormDisagreement { deployment_form: DeploymentIdFormDescriptor, single_use_form: SingleUseFormDescriptor }`;
//!     - `MerkleRootFormMismatch { expected: Option<MerkleRootForm>, received: Option<MerkleRootForm> }`;
//!     - `InvalidExecutionScopeForOperation { operation_kind: FilesystemOperationKind, execution_scope: IdempotencyScopeKind }`;
//!     - `StagingTempScopeMismatch { path_scope: IdempotencyScopeKind, execution_scope: IdempotencyScopeKind }`.
//!   - Slot projection `pub const fn offending_slot(&self) -> Option<FilesystemInputSlot>`: exhaustive `match` returning `Some(FilesystemInputSlot)` on every slot-attributable refusal variant and `None` on member-wide or stage-wide refusal variants so receipt-validation callers obtain the canonical `FilesystemInputSlot` directly without inspecting diagnostic text.
//! - Behind `#[cfg(any(test, feature = "test-support"))]`:
//!   - `AcceptFilesystemStageDepsOverrides` (`#[derive(Default)]`) and `build_accept_filesystem_stage_deps`;
//!   - `AcceptFilesystemStageParamsOverrides` (`#[derive(Default)]` holding `pub plan_params: Option<FilesystemStagePlanParams>`) and `build_accept_filesystem_stage_params<'a>(declaration: &'a FilesystemDeclaration, overrides: AcceptFilesystemStageParamsOverrides) -> AcceptFilesystemStageParams<'a>` taking the handed `&'a FilesystemDeclaration` ahead of `overrides`;
//!   - `AcceptFilesystemStagePayloadOverrides` (`#[derive(Default)]` holding one `Option` override per field of `AcceptFilesystemStagePayload`) and `build_accept_filesystem_stage_payload`;
//!   - `pub fn mock_accept_filesystem_stage(_deps: &AcceptFilesystemStageDeps, _params: AcceptFilesystemStageParams<'_>, _payload: AcceptFilesystemStagePayload) -> AcceptFilesystemStageReturn` matching `AcceptFilesystemStageFn` with zero extra parameters.
//!
//! Branches (`accept_filesystem_stage`):
//! - `BRANCH-ACCEPT-HOLDER-SCOPE-MISMATCH`: Condition: `params.plan_params.holder_scope() != params.declaration.holder_scope()`.
//!   Decision: compares the stage's `FilesystemHolderScope` against the member declaration's single least-authority `FilesystemHolderScope` as typed identifiers (because each `IFilesystemPort` handle is confined at construction to one `SI-05` store or configuration root, admitting any other scope would widen authority across store boundaries).
//!   Dependency: `FilesystemStagePlanParams::holder_scope` and `FilesystemDeclaration::holder_scope` from [`crate::declaration`].
//!   Outcome: returns `Err(FilesystemCompositionRefusal::HolderScopeMismatch { declared_scope: params.declaration.holder_scope(), requested_scope: params.plan_params.holder_scope() })`.
//! - `BRANCH-ACCEPT-OPERATION-NOT-ADMITTED`: Condition: `params.plan_params.holder_scope() == params.declaration.holder_scope()` and `!params.declaration.admitted_operations().contains(&params.plan_params.operation_kind())`.
//!   Decision: refuses a `FilesystemOperationKind` absent from the member declaration's `admitted_operations` `BTreeSet`.
//!   Dependency: `FilesystemDeclaration::{identifier, holder_scope, admitted_operations}` and `FilesystemStagePlanParams::operation_kind` from [`crate::declaration`].
//!   Outcome: returns `Err(FilesystemCompositionRefusal::OperationNotAdmitted { member: params.declaration.identifier(), holder_scope: params.declaration.holder_scope(), requested_operation: params.plan_params.operation_kind() })`.
//! - `BRANCH-ACCEPT-IO-BYTES-EXCEED-MEMBER-CEILING`: Condition: holder scope and operation are admitted, and `params.plan_params.max_io_bytes() > params.declaration.max_supported_io_bytes()`.
//!   Decision: rejects a stage I/O byte ceiling exceeding the member's declared `max_supported_io_bytes` bound ahead of runtime buffer allocation.
//!   Dependency: `FilesystemStagePlanParams::max_io_bytes` and `FilesystemDeclaration::max_supported_io_bytes` from [`crate::declaration`].
//!   Outcome: returns `Err(FilesystemCompositionRefusal::IoBytesExceedMemberCeiling { requested_max_io_bytes: params.plan_params.max_io_bytes(), member_max_supported_io_bytes: params.declaration.max_supported_io_bytes() })`.
//! - `BRANCH-ACCEPT-DEADLINE-EXCEEDS-MEMBER-CEILING`: Condition: holder scope, operation, and I/O byte ceiling hold, and `params.plan_params.call_deadline_millis() > params.declaration.max_supported_deadline_millis()`.
//!   Decision: rejects a stage process-boundary deadline exceeding the member's declared `max_supported_deadline_millis` bound.
//!   Dependency: `FilesystemStagePlanParams::call_deadline_millis` and `FilesystemDeclaration::max_supported_deadline_millis` from [`crate::declaration`].
//!   Outcome: returns `Err(FilesystemCompositionRefusal::DeadlineExceedsMemberCeiling { requested_deadline_millis: params.plan_params.call_deadline_millis(), member_max_supported_deadline_millis: params.declaration.max_supported_deadline_millis() })`.
//! - `BRANCH-ACCEPT-INCOMPATIBLE-PATH-FORM-FOR-OPERATION`: Condition: member scope, operation, and ceilings hold, and `(params.plan_params.operation_kind(), params.plan_params.expected_input_forms().target_path_form().kind())` is `(EnsureScopedDirectory | ReadCommittedEntry | AtomicTempThenRenameWrite, SameVolumeStagingTemp)` or `(FinalizeProvisionalWrite | CompensateProvisionalWrite | RemoveScopedEntry, RootDirectory)`.
//!   Decision: exhaustive `match` over `(FilesystemOperationKind, FilesystemPathFormKind)` refuses `{holder_root}/tmp/` staging-file descriptors on directory creation, committed-entry reads, and committed atomic-rename targets (preventing uncommitted `.tmp` or `.bak` staging artifacts from becoming serveable or acting as committed targets under `PR-04`), and refuses `RootDirectory` on provisional-write finalization, rollback, and entry removal (preventing entry-level cleanup or rollback from unlinking or replacing the holder's `SI-05` confinement root).
//!   Dependency: `FilesystemStagePlanParams::{operation_kind, expected_input_forms}`, `FilesystemInputSlotForms::target_path_form`, and `FilesystemPathFormDescriptor::kind` from [`crate::declaration`].
//!   Outcome: returns `Err(FilesystemCompositionRefusal::IncompatiblePathFormForOperation { operation_kind: params.plan_params.operation_kind(), path_form_kind: params.plan_params.expected_input_forms().target_path_form().kind() })`.
//! - `BRANCH-ACCEPT-DIRECTORY-OPERATION-REQUIRES-DIRECTORY-PERMISSION`: Condition: path form kind is compatible with `operation_kind`, `params.plan_params.operation_kind() == FilesystemOperationKind::EnsureScopedDirectory`, and `!params.plan_params.expected_input_forms().principal_permission_form().is_directory_posture()`.
//!   Decision: requires `PrincipalPermissionFormDescriptor::DirectoryExclusive` on `EnsureScopedDirectory` stages so created or verified directories enforce intended-principal-exclusive traversal and entry creation (`SI-05`).
//!   Dependency: `FilesystemInputSlotForms::principal_permission_form` and `PrincipalPermissionFormDescriptor::is_directory_posture` from [`crate::declaration`].
//!   Outcome: returns `Err(FilesystemCompositionRefusal::DirectoryOperationRequiresDirectoryPermission { actual_permission: params.plan_params.expected_input_forms().principal_permission_form() })`.
//! - `BRANCH-ACCEPT-PATH-FORM-NOT-ADMITTED`: Condition: operation-level path and permission postures hold, and `!params.declaration.admitted_path_forms().contains(&params.plan_params.expected_input_forms().target_path_form())`.
//!   Decision: refuses a stage target path form descriptor absent from the member declaration's `admitted_path_forms` `BTreeSet`.
//!   Dependency: `FilesystemDeclaration::admitted_path_forms` and `FilesystemInputSlotForms::target_path_form` from [`crate::declaration`].
//!   Outcome: returns `Err(FilesystemCompositionRefusal::PathFormNotAdmitted { target_path_form: params.plan_params.expected_input_forms().target_path_form() })`.
//! - `BRANCH-ACCEPT-PERMISSION-FORM-NOT-ADMITTED`: Condition: target path form is admitted, and `!params.declaration.admitted_permission_forms().contains(&params.plan_params.expected_input_forms().principal_permission_form())`.
//!   Decision: refuses a principal-permission form descriptor absent from the member declaration's `admitted_permission_forms` `BTreeSet` (`SI-05`).
//!   Dependency: `FilesystemDeclaration::admitted_permission_forms` and `FilesystemInputSlotForms::principal_permission_form` from [`crate::declaration`].
//!   Outcome: returns `Err(FilesystemCompositionRefusal::PermissionFormNotAdmitted { permission_form: params.plan_params.expected_input_forms().principal_permission_form() })`.
//! - `BRANCH-ACCEPT-ATOMIC-WRITE-FORM-NOT-ADMITTED`: Condition: target path and permission forms are admitted, `params.plan_params.expected_input_forms().atomic_write_form()` is `Some(write_form)`, and `!params.declaration.admitted_atomic_write_forms().contains(&write_form)`.
//!   Decision: refuses an `AtomicWriteFormDescriptor` absent from the member declaration's `admitted_atomic_write_forms` `BTreeSet` (`PR-04`).
//!   Dependency: `FilesystemDeclaration::admitted_atomic_write_forms` and `FilesystemInputSlotForms::atomic_write_form` from [`crate::declaration`].
//!   Outcome: returns `Err(FilesystemCompositionRefusal::AtomicWriteFormNotAdmitted { atomic_write_form: write_form })`.
//! - `BRANCH-ACCEPT-SINGLE-USE-FORM-NOT-ADMITTED`: Condition: path, permission, and atomic-write forms are admitted, `params.plan_params.expected_input_forms().single_use_input_form()` is `Some(single_use_form)` (from [`boundary_wrappers::single_use_wrapper`]), and `!params.declaration.admitted_single_use_forms().contains(&single_use_form)`.
//!   Decision: refuses a `SingleUseFormDescriptor` absent from the member declaration's `admitted_single_use_forms` `BTreeSet`.
//!   Dependency: `FilesystemDeclaration::admitted_single_use_forms` and `FilesystemInputSlotForms::single_use_input_form` from [`crate::declaration`].
//!   Outcome: returns `Err(FilesystemCompositionRefusal::SingleUseFormNotAdmitted { single_use_form })`.
//! - `BRANCH-ACCEPT-FINALITY-NOT-ADMITTED`: Condition: expected input slot forms are admitted, `params.plan_params.effect_declaration()` is `FilesystemEffectDeclaration::Irreversible(finality)`, and `!params.declaration.admitted_finality_declarations().contains(&finality)`.
//!   Decision: exhaustive `match` over `FilesystemEffectDeclaration` verifies that every irreversible stage's `FilesystemFinalityDeclaration` (covering `FilesystemFinalityMode`, `CompensableWiringDescriptor`, `FilesystemCrashRepetitionPolicy`, and `SettlementOutcomeRecordVersion` from [`boundary_wrappers::idempotency_primitives`]) is admitted by the member declaration's `BTreeSet`.
//!   Dependency: `FilesystemStagePlanParams::effect_declaration` and `FilesystemDeclaration::admitted_finality_declarations` from [`crate::declaration`].
//!   Outcome: returns `Err(FilesystemCompositionRefusal::FinalityNotAdmitted { finality })`.
//! - `BRANCH-ACCEPT-NESTED-COMPENSABLE-ON-SAGA-LEG-REFUSED`: Condition: `params.plan_params.effect_declaration()` is `FilesystemEffectDeclaration::Irreversible(finality)` admitted by `params.declaration`, `params.plan_params.operation_kind()` is `FinalizeProvisionalWrite` or `CompensateProvisionalWrite`, and `finality.finality_mode() == FilesystemFinalityMode::Compensable`.
//!   Decision: refuses `Compensable` finality on `FinalizeProvisionalWrite` and `CompensateProvisionalWrite` because saga finalizer and compensation legs settle provisional backups created by an earlier `Compensable` write and execute as `Resumable` key-idempotent legs retried to completion rather than declaring recursive nested compensation.
//!   Dependency: `FilesystemStagePlanParams::operation_kind` and `FilesystemFinalityDeclaration::finality_mode` from [`crate::declaration`].
//!   Outcome: returns `Err(FilesystemCompositionRefusal::NestedCompensableFinalityOnSagaLeg { operation_kind: params.plan_params.operation_kind() })`.
//! - `BRANCH-ACCEPT-CRASH-REPETITION-NOT-ADMITTED`: Condition: `params.plan_params.effect_declaration()` is `FilesystemEffectDeclaration::Irreversible(finality)` admitted by `params.declaration` with valid finality mode for `operation_kind`, `finality.crash_repetition_policy() == FilesystemCrashRepetitionPolicy::IdempotentTargetConvergence`, and `!params.plan_params.admits_crash_repetition()`.
//!   Decision: exhaustive `match` over `FilesystemCrashRepetitionPolicy` admits `DeduplicatedByStagingKey` without extra repetition permission and refuses `IdempotentTargetConvergence` unless `FilesystemStagePlanParams::admits_crash_repetition` explicitly admits post-crash target-convergence re-execution in the plan.
//!   Dependency: `FilesystemFinalityDeclaration::crash_repetition_policy` and `FilesystemStagePlanParams::admits_crash_repetition` from [`crate::declaration`].
//!   Outcome: returns `Err(FilesystemCompositionRefusal::CrashRepetitionNotAdmitted { operation_kind: params.plan_params.operation_kind(), policy: finality.crash_repetition_policy() })`.
//! - `BRANCH-ACCEPT-RECEIVED-PATH-FORM-INVALID`: Condition: member declaration and stage plan checks succeed, and `payload.target_path_form.validate()` returns `Err(declaration_error)`.
//!   Decision: validates the incoming `FilesystemPathFormDescriptor` prior to comparison or receipt decode so out-of-bounds relative depths, disallowed `IdentityPartitioned` scopes, non-`CT-MERKLE-512-4K-V1` `PlaintextCasStore` layouts (`PR-04`), invalid `CiphertextStore` Merkle roles, and `SagaRun` staging temp descriptors fail closed with the underlying `FilesystemDeclarationError` intact.
//!   Dependency: `FilesystemPathFormDescriptor::validate` from [`crate::declaration`].
//!   Outcome: returns `Err(FilesystemCompositionRefusal::Declaration(declaration_error))`.
//! - `BRANCH-ACCEPT-TARGET-PATH-FORM-MISMATCH`: Condition: `payload.target_path_form` passes `validate()`, and `payload.target_path_form != params.plan_params.expected_input_forms().target_path_form()`.
//!   Decision: refuses a received target path form descriptor disagreeing with the admitted stage plan's `TargetPath` slot descriptor.
//!   Dependency: `FilesystemInputSlotForms::target_path_form` from [`crate::declaration`].
//!   Outcome: returns `Err(FilesystemCompositionRefusal::TargetPathFormMismatch { expected: params.plan_params.expected_input_forms().target_path_form(), received: payload.target_path_form })`.
//! - `BRANCH-ACCEPT-PRINCIPAL-ID-FORM-MISMATCH`: Condition: `payload.target_path_form` matches `expected_input_forms.target_path_form()`, and `payload.principal_id_form` differs from the `Option<PrincipalIdFormDescriptor>` projected from `payload.target_path_form` (`Some(principal_form)` on `IdentityPartitioned { principal_form, .. }`; `None` on `RootDirectory`, `NamedRelativeEntry`, `ContentAddressedMerkle`, and `SameVolumeStagingTemp`).
//!   Decision: exhaustive `match` over `FilesystemPathFormDescriptor` enforces exact cross-slot agreement between `IdentityPartitioned` path descriptors and any received `PrincipalIdFormDescriptor` from [`protocol_products::deployment_identity`], refusing missing, mismatched (`20`-byte EVM versus `64`-byte `Chain_PQ`), or unanchored principal descriptors before receipt decode.
//!   Dependency: none.
//!   Outcome: returns `Err(FilesystemCompositionRefusal::PrincipalIdFormMismatch { expected, received: payload.principal_id_form })`.
//! - `BRANCH-ACCEPT-DEPLOYMENT-ID-FORM-MISMATCH`: Condition: `payload.target_path_form` and `payload.principal_id_form` match, and `payload.deployment_id_form` differs from the `Option<DeploymentIdFormDescriptor>` projected from `payload.target_path_form` (`optional_deployment_form` on `IdentityPartitioned { optional_deployment_form, .. }`; `None` on `RootDirectory`, `NamedRelativeEntry`, `ContentAddressedMerkle`, and `SameVolumeStagingTemp`).
//!   Decision: exhaustive `match` over `FilesystemPathFormDescriptor` enforces exact cross-slot agreement between `IdentityPartitioned` path descriptors and any received `DeploymentIdFormDescriptor` from [`protocol_products::deployment_identity`].
//!   Dependency: none.
//!   Outcome: returns `Err(FilesystemCompositionRefusal::DeploymentIdFormMismatch { expected, received: payload.deployment_id_form })`.
//! - `BRANCH-ACCEPT-PRINCIPAL-PERMISSION-FORM-MISMATCH`: Condition: target path and identity-partition descriptors match, and `payload.principal_permission_form != params.plan_params.expected_input_forms().principal_permission_form()`.
//!   Decision: refuses a received `PrincipalPermissionFormDescriptor` disagreeing with the admitted stage plan's `PrincipalPermission` slot (`SI-05`).
//!   Dependency: `FilesystemInputSlotForms::principal_permission_form` from [`crate::declaration`].
//!   Outcome: returns `Err(FilesystemCompositionRefusal::PrincipalPermissionFormMismatch { expected: params.plan_params.expected_input_forms().principal_permission_form(), received: payload.principal_permission_form })`.
//! - `BRANCH-ACCEPT-MEMORY-ONLY-SECRET-REFUSED`: Condition: path and permission slots match, and `payload.secret_payload_form` is `Some(secret_form)` with `secret_form.custody_class() == SecretCustodyClass::MemoryOnly` (evaluated on `FilesystemInputSlot::AtomicWritePayload` ahead of `SingleUseToken` for deterministic slot attribution) or `payload.single_use_input_form` is `Some(single_use_form)` with `single_use_form.custody_class() == Some(SecretCustodyClass::MemoryOnly)` (on `FilesystemInputSlot::SingleUseToken`).
//!   Decision: refuses `SecretCustodyClass::MemoryOnly` secret material (decrypted credentials, piece-group keys, verification secrets, cipher state, pairing ephemera, trapdoor intermediates, protocol witnesses, transient KDF outputs, and entropy draws) prior to receipt decode or single-use commitment so non-persistable secrets never enter disk staging or custody.
//!   Dependency: `SecretFormDescriptor::{custody_class, material_kind}` from [`boundary_wrappers::secret_wrapper`] and `SingleUseFormDescriptor::{custody_class, material_kind}` from [`boundary_wrappers::single_use_wrapper`].
//!   Outcome: returns `Err(FilesystemCompositionRefusal::MemoryOnlySecretPersistence { slot, material_kind })`.
//! - `BRANCH-ACCEPT-ATOMIC-WRITE-FORM-MISMATCH`: Condition: zero memory-only secret descriptors appear in `payload`, and `payload.atomic_write_form != params.plan_params.expected_input_forms().atomic_write_form()`.
//!   Decision: refuses a missing, unexpected, or mismatched `AtomicWriteFormDescriptor` on `FilesystemInputSlot::AtomicWritePayload` prior to staging buffer allocation or receipt decode (`PR-04`).
//!   Dependency: `FilesystemInputSlotForms::atomic_write_form` from [`crate::declaration`].
//!   Outcome: returns `Err(FilesystemCompositionRefusal::AtomicWriteFormMismatch { expected: params.plan_params.expected_input_forms().atomic_write_form(), received: payload.atomic_write_form })`.
//! - `BRANCH-ACCEPT-SECRET-PAYLOAD-FORM-MISMATCH`: Condition: `payload.atomic_write_form` matches `expected_input_forms.atomic_write_form()`, and `payload.secret_payload_form` differs from the `Option<SecretFormDescriptor>` projected from `expected_input_forms.atomic_write_form()` (`Some(secret_form)` when `Some(write_form)` carries `PayloadPersistenceClass::CustodyProtectedSecret { secret_form }`; `None` when `PublicOrAtRestCiphertext` or `None`).
//!   Decision: exhaustive `match` over `Option<AtomicWriteFormDescriptor>` and `PayloadPersistenceClass` enforces exact agreement between the stage's declared persistence class and any `SecretWrapper` payload descriptor from [`boundary_wrappers::secret_wrapper`].
//!   Dependency: `FilesystemInputSlotForms::atomic_write_form` and `AtomicWriteFormDescriptor::payload_persistence` from [`crate::declaration`].
//!   Outcome: returns `Err(FilesystemCompositionRefusal::SecretPayloadFormMismatch { expected, received: payload.secret_payload_form })`.
//! - `BRANCH-ACCEPT-SINGLE-USE-FORM-MISMATCH`: Condition: `AtomicWritePayload` descriptors match, and `payload.single_use_input_form != params.plan_params.expected_input_forms().single_use_input_form()`.
//!   Decision: refuses a missing, unexpected, or mismatched `SingleUseFormDescriptor` on `FilesystemInputSlot::SingleUseToken` before borrowing or committing any `SingleUseWrapper` from [`boundary_wrappers::single_use_wrapper`].
//!   Dependency: `FilesystemInputSlotForms::single_use_input_form` from [`crate::declaration`].
//!   Outcome: returns `Err(FilesystemCompositionRefusal::SingleUseFormMismatch { expected: params.plan_params.expected_input_forms().single_use_input_form(), received: payload.single_use_input_form })`.
//! - `BRANCH-ACCEPT-SINGLE-USE-DEPLOYMENT-DISAGREEMENT`: Condition: `payload.single_use_input_form` matches `expected_input_forms.single_use_input_form()`, `payload.deployment_id_form` is `Some(deployment_form)`, and `payload.single_use_input_form` is `Some(single_use_form)` with `single_use_form.public_material_kind() == Some(PublicSingleUseMaterialKind::DeploymentId)` while `deployment_form.single_use_form_descriptor() != single_use_form`.
//!   Decision: enforces cross-slot byte-width and material-kind agreement between an `IdentityPartitioned` `DeploymentIdFormDescriptor` and a `PublicSingleUseMaterialKind::DeploymentId` single-use allocation token (`SingleUseDeploymentId`).
//!   Dependency: `SingleUseFormDescriptor::public_material_kind` from [`boundary_wrappers::single_use_wrapper`] and `DeploymentIdFormDescriptor::single_use_form_descriptor` from [`protocol_products::deployment_identity`].
//!   Outcome: returns `Err(FilesystemCompositionRefusal::SingleUseDeploymentFormDisagreement { deployment_form, single_use_form })`.
//! - `BRANCH-ACCEPT-MERKLE-ROOT-FORM-MISMATCH`: Condition: path, permission, atomic-write, and single-use slots match, and `payload.merkle_root_form != params.plan_params.expected_input_forms().merkle_root_form()`.
//!   Decision: enforces exact agreement on `FilesystemInputSlot::MerkleCommitmentRoot` over `MerkleRootForm` from [`protocol_products::merkle_commitment`], refusing missing, unexpected, `PlaintextAbsent`, or mismatched commitment-scheme or object-role descriptors (including non-`CT-MERKLE-512-4K-V1` plaintext roots on `PlaintextCasStore`, `PR-04`) prior to receipt decoding.
//!   Dependency: `FilesystemInputSlotForms::merkle_root_form` from [`crate::declaration`].
//!   Outcome: returns `Err(FilesystemCompositionRefusal::MerkleRootFormMismatch { expected: params.plan_params.expected_input_forms().merkle_root_form(), received: payload.merkle_root_form })`.
//! - `BRANCH-ACCEPT-EXECUTION-SCOPE-INVALID`: Condition: all input slots match, `payload.execution_scope_kind` is `Some(execution_scope)` (from [`boundary_wrappers::idempotency_primitives`]), and `(params.plan_params.operation_kind(), execution_scope)` is `(_, IdempotencyScopeKind::SagaRun)`, `(FinalizeProvisionalWrite, StageExecution | InnerFamilyCall | SagaCompensation)`, `(CompensateProvisionalWrite, StageExecution | InnerFamilyCall | SagaFinalizer)`, or `(EnsureScopedDirectory | ReadCommittedEntry | AtomicTempThenRenameWrite | RemoveScopedEntry, SagaFinalizer | SagaCompensation)`.
//!   Decision: exhaustive `match` over `(FilesystemOperationKind, IdempotencyScopeKind)` rejects run-level `SagaRun` keys across all filesystem calls, binds `FinalizeProvisionalWrite` exclusively to `SagaFinalizer` and `CompensateProvisionalWrite` exclusively to `SagaCompensation`, and confines primary stage operations to `StageExecution` or `InnerFamilyCall`.
//!   Dependency: `FilesystemStagePlanParams::operation_kind` from [`crate::declaration`].
//!   Outcome: returns `Err(FilesystemCompositionRefusal::InvalidExecutionScopeForOperation { operation_kind: params.plan_params.operation_kind(), execution_scope })`.
//! - `BRANCH-ACCEPT-STAGING-TEMP-SCOPE-MISMATCH`: Condition: `payload.execution_scope_kind` is `Some(execution_scope)` valid for `operation_kind`, and `payload.target_path_form` is `FilesystemPathFormDescriptor::SameVolumeStagingTemp { scope_kind: path_scope, .. }` with `path_scope != execution_scope`.
//!   Decision: refuses a staging temp path descriptor whose `IdempotencyScopeKind` disagrees with the active call's `execution_scope_kind` so `.tmp` and `.bak` paths derived from `(StageIdempotencyKey, FencingToken)` stay confined to their declared execution leg.
//!   Dependency: none.
//!   Outcome: returns `Err(FilesystemCompositionRefusal::StagingTempScopeMismatch { path_scope, execution_scope })`.
//! - `BRANCH-ACCEPT-STAGE-ADMITTED`: Condition: member declaration, stage plan parameters, operation-to-path and directory-permission postures, finality and crash-repetition rules, all received slot descriptors (`TargetPath`, `PrincipalPermission`, `AtomicWritePayload`, `SingleUseToken`, `MerkleCommitmentRoot`), identity-partition descriptors, and optional execution scope satisfy every invariant.
//!   Decision: projects the deterministic `FilesystemOutputFormDescriptor` from `&params.plan_params`, recording `operation_kind`, `holder_scope`, `committed_path_form`, `applied_permission_form`, `max_output_bytes`, `verified_merkle_root_form`, `effect_declaration`, and explicit `FilesystemInputSlot` inheritance provenance.
//!   Dependency: `FilesystemOutputFormDescriptor::from_admitted_stage` from [`crate::declaration`].
//!   Outcome: returns `Ok(FilesystemOutputFormDescriptor)` directly.
//!
//! Branches (`FilesystemCompositionRefusal::offending_slot`, `FilesystemCompositionRefusal::fmt` for `std::fmt::Display`, and `FilesystemCompositionRefusal::source` for `std::error::Error`):
//! - `BRANCH-REFUSAL-OFFENDING-SLOT-ATTRIBUTED`: Condition: `self` is a slot-attributable variant of `FilesystemCompositionRefusal` (`Declaration`, `IncompatiblePathFormForOperation`, `PathFormNotAdmitted`, `TargetPathFormMismatch`, `PrincipalIdFormMismatch`, `DeploymentIdFormMismatch`, or `StagingTempScopeMismatch` for `TargetPath`; `DirectoryOperationRequiresDirectoryPermission`, `PermissionFormNotAdmitted`, or `PrincipalPermissionFormMismatch` for `PrincipalPermission`; `AtomicWriteFormNotAdmitted`, `AtomicWriteFormMismatch`, or `SecretPayloadFormMismatch` for `AtomicWritePayload`; `SingleUseFormNotAdmitted`, `SingleUseFormMismatch`, or `SingleUseDeploymentFormDisagreement` for `SingleUseToken`; `MerkleRootFormMismatch` for `MerkleCommitmentRoot`; or `MemoryOnlySecretPersistence { slot, .. }` carrying its `slot`).
//!   Decision: exhaustive `match` with zero wildcard arms projects the variant onto its owning `FilesystemInputSlot` so receipt-validation callers map slot refusals onto `ReceiptFormRefusal` via `FilesystemInputSlot::name` without parsing diagnostic text.
//!   Dependency: none.
//!   Outcome: returns `Some(FilesystemInputSlot)`.
//! - `BRANCH-REFUSAL-OFFENDING-SLOT-NONE`: Condition: `self` is a member-wide or stage-wide variant of `FilesystemCompositionRefusal` (`HolderScopeMismatch`, `OperationNotAdmitted`, `IoBytesExceedMemberCeiling`, `DeadlineExceedsMemberCeiling`, `FinalityNotAdmitted`, `NestedCompensableFinalityOnSagaLeg`, `CrashRepetitionNotAdmitted`, or `InvalidExecutionScopeForOperation`).
//!   Decision: exhaustive `match` with zero wildcard arms classifies the refusal as stage-level rather than attributable to a single input slot.
//!   Dependency: none.
//!   Outcome: returns `None`.
//! - `BRANCH-REFUSAL-DISPLAY-SECRET-FREE`: Condition: any `FilesystemCompositionRefusal` variant is formatted through `std::fmt::Display`.
//!   Decision: exhaustive `match` formats canonical identifier spellings (`name()`), closed form-descriptor summaries, numeric bounds, or carried `FilesystemDeclarationError` diagnostics without reading or emitting raw secret bytes.
//!   Dependency: canonical `name()` methods and `Display` implementations across [`crate::declaration`], [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`boundary_wrappers::idempotency_primitives`], [`protocol_products::deployment_identity`], and [`protocol_products::merkle_commitment`].
//!   Outcome: writes a secret-free diagnostic message and returns `std::fmt::Result`.
//! - `BRANCH-REFUSAL-SOURCE-DECLARATION`: Condition: `self` is `FilesystemCompositionRefusal::Declaration(inner)` queried via `std::error::Error::source`.
//!   Decision: exhaustive `match` exposes the carried `FilesystemDeclarationError` reference unchanged as the underlying cause.
//!   Dependency: none.
//!   Outcome: returns `Some(inner)`.
//! - `BRANCH-REFUSAL-SOURCE-NONE`: Condition: `self` is any local composition-refusal variant of `FilesystemCompositionRefusal` queried via `std::error::Error::source`.
//!   Decision: exhaustive `match` reports no lower error source.
//!   Dependency: none.
//!   Outcome: returns `None`.
//!
//! Branches (`#[cfg(any(test, feature = "test-support"))]` builders and function mock):
//! - `BRANCH-TEST-SUPPORT-BUILDERS-AND-FUNCTION-MOCK`: Condition: test or downstream `test-support` consumer calls `build_accept_filesystem_stage_deps`, `build_accept_filesystem_stage_params`, `build_accept_filesystem_stage_payload`, or `mock_accept_filesystem_stage`.
//!   Decision: constructs valid default and override-customized `AcceptFilesystemStageDeps`, `AcceptFilesystemStageParams<'a>` (taking handed `&'a FilesystemDeclaration` ahead of `overrides` and aligning default `FilesystemStagePlanParams` with the declaration), and `AcceptFilesystemStagePayload` matching the default `FilesystemStagePlanParams`, while `mock_accept_filesystem_stage` implements `AcceptFilesystemStageFn` with zero extra parameters and returns a built `FilesystemOutputFormDescriptor`.
//!   Dependency: `build_filesystem_stage_plan_params` and `build_filesystem_output_form_descriptor` from [`crate::declaration`].
//!   Outcome: returns valid production-typed `AcceptFilesystemStageDeps`, `AcceptFilesystemStageParams<'a>`, `AcceptFilesystemStagePayload`, or `Ok(FilesystemOutputFormDescriptor)`.

mod interface;
#[cfg(any(test, feature = "test-support"))]
mod mock;
mod refusal;
mod stage_acceptance;

pub use self::interface::{
    AcceptFilesystemStageDeps, AcceptFilesystemStageFn, AcceptFilesystemStageParams,
    AcceptFilesystemStagePayload, AcceptFilesystemStageReturn, FilesystemCompositionRefusal,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock::{
    AcceptFilesystemStageDepsOverrides, AcceptFilesystemStageParamsOverrides,
    AcceptFilesystemStagePayloadOverrides, build_accept_filesystem_stage_deps,
    build_accept_filesystem_stage_params, build_accept_filesystem_stage_payload,
    mock_accept_filesystem_stage,
};
pub use self::stage_acceptance::accept_filesystem_stage;

#[cfg(test)]
mod test;
#[cfg(test)]
mod test_deployment_merkle_and_scopes;
#[cfg(test)]
mod test_finality_and_admitted;
#[cfg(test)]
mod test_received_slots;
#[cfg(test)]
mod test_refusal_and_support;
#[cfg(test)]
mod test_refusal_diagnostics;
