//! Lifecycle platform, lock-scope, service-persistence form, and compensable or resumable finality acceptance function over [`crate::declaration`], [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`boundary_wrappers::idempotency_primitives`], [`protocol_products::deployment_identity`], and [`protocol_products::merkle_commitment`].
//!
//! This pure, deterministic family-acceptance folder owns `accept_lifecycle`, the single pre-run fold and pre-decode receipt form-acceptance entrypoint for `lifecycle-port`, with zero process-boundary dependencies and zero runtime payload-byte inspection.
//! Given a member's `LifecycleMemberDeclaration` and stage `LifecycleStagePlanParams` from [`crate::declaration`] together with the stage's `LifecycleInputFormBundle` and optional `SingleUseFormDescriptor` from [`boundary_wrappers::single_use_wrapper`], `accept_lifecycle` verifies host-platform identity, privilege-scope and lock-scope membership, `PrincipalIdFormDescriptor` membership from [`protocol_products::deployment_identity`], daemon binary `MerkleCodecKind` membership from [`protocol_products::merkle_commitment`], operation and `Compensable`/`Resumable` finality compatibility, post-effect refusal posture, crash-repetition admission, and cross-slot authorization-kind and relation completeness.
//! Once declaration and stage-plan constraints hold, `accept_lifecycle` verifies command and authorization slot form agreement and non-memory-only single-use durable custody eligibility via `SecretCustodyClass` from [`boundary_wrappers::secret_wrapper`], returning `LifecycleAcceptedForms` (including `CompatibilitySuiteIdFormDescriptor`, `MerkleRootForm`, `SingleUseCommitMode`, admitted `ExecutionIdempotencyScopeKind` sets, and `OutputSlotCustodyMode` from [`boundary_wrappers::idempotency_primitives`]) or `LifecycleCompositionRefusal` directly with no per-function return wrapper.
//! Operating exclusively over closed form descriptors and static declarations lets `plan-orchestrator` fold and refuse incompatible OS service or single-instance lock compositions ahead of member construction or side effects (`IC-05`), while letting `crate::call`, `crate::reconcile`, and OS lifecycle adapters run the identical acceptance check on receipt ahead of product decoding without consuming move-only `SingleUseLifecycleAuthorizationProduct` inputs (`SI-06`, `IC-03`).
//!
//! Requirements:
//! - `IC-05`
//! - `SI-06`
//! - `IC-03`
//!
//! Architectural surface and owned types:
//! - Standalone acceptance slots, direct return alias, and function-pointer alias:
//!   - `LifecycleAcceptanceDeps` (`Clone`, `Copy`, `Debug`, `Default`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`): fieldless dependency struct (`pub struct LifecycleAcceptanceDeps;`) supplying the `deps` slot with zero unused collaborator handles because acceptance performs pure deterministic form and declaration checks.
//!   - `LifecycleAcceptanceParams { pub declaration: LifecycleMemberDeclaration, pub plan_params: LifecycleStagePlanParams }` (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`) carrying the selected OS lifecycle member's static declaration and the stage plan parameters from [`crate::declaration`].
//!   - `LifecycleAcceptancePayload { pub input_forms: LifecycleInputFormBundle, pub received_single_use_form: Option<SingleUseFormDescriptor> }` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`) pairing the per-slot `LifecycleInputFormBundle` from [`crate::declaration`] with the optional `SingleUseFormDescriptor` from [`boundary_wrappers::single_use_wrapper`] (`None` when the authorization slot is `Absent`, or borrowed via `SingleUseLifecycleAuthorizationProduct::single_use_form_descriptor` on receipt without consuming the wrapper).
//!   - `LifecycleAcceptanceReturn` (`Result<LifecycleAcceptedForms, LifecycleCompositionRefusal>`) and `LifecycleAcceptanceFn` (`fn(&LifecycleAcceptanceDeps, LifecycleAcceptanceParams, LifecycleAcceptancePayload) -> LifecycleAcceptanceReturn`), returning the computed form record or composition refusal directly with no per-function return wrapper, implemented by `pub fn accept_lifecycle(deps: &LifecycleAcceptanceDeps, params: LifecycleAcceptanceParams, payload: LifecycleAcceptancePayload) -> LifecycleAcceptanceReturn`.
//! - Computed output form and stage-execution contract record `LifecycleAcceptedForms` (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`):
//!   - Member, operation, and scope fields: `pub member: LifecycleIdentifier`, `pub operation: LifecycleOperationKind`, `pub target_kind: LifecycleTargetKind`, `pub host_platform: LifecycleHostPlatform`, `pub privilege_scope: LifecyclePrivilegeScope`, and `pub lock_scope: LifecycleLockScope` from [`crate::declaration`].
//!   - Upstream protocol-product descriptor projections: `pub principal_id_form: PrincipalIdFormDescriptor` and `pub suite_id_form: Option<CompatibilitySuiteIdFormDescriptor>` (`None` on `SingleInstanceLock`, `Some(plan_params.suite_id_form())` on `DaemonService`) from [`protocol_products::deployment_identity`], plus `pub binary_root_codec: Option<MerkleCodecKind>` and `pub binary_root_form: Option<MerkleRootForm>` (`None` on `SingleInstanceLock`, `Some(MerkleRootForm::PlaintextPublic { codec_kind })` on `DaemonService`) from [`protocol_products::merkle_commitment`].
//!   - Accepted input-slot, single-use custody, and cross-slot relation fields: `pub accepted_command_form: LifecycleCommandFormDescriptor`, `pub accepted_authorization_slot: LifecycleAuthorizationSlotForm`, `pub accepted_single_use_form: Option<SingleUseFormDescriptor>` and `pub single_use_commit_mode: Option<SingleUseCommitMode>` (`None` when `Absent`, `Some(SingleUseCommitMode::DurableStoreCustody)` when `Required`) from [`boundary_wrappers::single_use_wrapper`], `pub single_use_secret_custody_class: Option<SecretCustodyClass>` from [`boundary_wrappers::secret_wrapper`], and `pub enforced_slot_relation: Option<LifecycleSlotRelation>` (`None` when `Absent`, `Some(LifecycleSlotRelation::MatchingPrincipalUnitAndFencingFloor)` when `Required`).
//!   - Finality and crash-repetition fields: `pub stage_finality: Option<LifecycleFinalityDeclaration>` (`None` on read-only `Inspection`, `Some(...)` constructed infallibly via `LifecycleFinalityDeclaration::new` on `PrimaryMutation` and `SagaCompletion`), `pub requires_compensation_and_finalizer: bool`, and `pub crash_repetition_behavior: LifecycleCrashRepetitionBehavior`.
//!   - Execution-scope, durable output-slot, and output-inheritance fields: `pub admitted_execution_scopes: BTreeSet<ExecutionIdempotencyScopeKind>` (`[StageExecution, InnerFamilyCall]` on `Inspection` and `PrimaryMutation`, `[saga_op.required_execution_scope()]` on `SagaCompletion`) and `pub settled_output_slot_custody: Option<OutputSlotCustodyMode>` (`None` on `Inspection`, `Some(OutputSlotCustodyMode::PublicMultiUse)` on irreversible mutations) from [`boundary_wrappers::idempotency_primitives`], `pub computed_outcome_form: LifecycleOutcomeFormDescriptor`, and `pub inherited_output_fields: &'static [LifecycleInheritedFieldBinding]`.
//! - Distinct pre-run and receipt-form refusal error `LifecycleCompositionRefusal` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`, holding zero `Arc`/`Rc` handles, zero raw secret bytes, and zero text names, separate from `LifecycleDeclarationError` and runtime `LifecycleError`), exposing `pub const fn refused_input_slot(&self) -> Option<LifecycleInputSlot>`:
//!   - Declaration platform, scope, and descriptor variants (`refused_input_slot` returning `None`):
//!     `HostPlatformMismatch { member: LifecycleIdentifier, declared_platform: LifecycleHostPlatform, requested_platform: LifecycleHostPlatform }`, `UnacceptedPrivilegeScope { member: LifecycleIdentifier, requested_scope: LifecyclePrivilegeScope }`, `UnacceptedLockScope { member: LifecycleIdentifier, requested_scope: LifecycleLockScope }`, `UnacceptedPrincipalIdForm { member: LifecycleIdentifier, requested_form: PrincipalIdFormDescriptor }`, and `UnacceptedBinaryRootCodec { member: LifecycleIdentifier, requested_codec: MerkleCodecKind }`.
//!   - Operation, finality, crash-repetition, and cross-slot relation variants (`refused_input_slot` returning `None`):
//!     `UnacceptedOperation { member: LifecycleIdentifier, requested_operation: LifecycleOperationKind }`, `UnacceptedFinalityMode { member: LifecycleIdentifier, operation: LifecycleOperationKind, requested_finality: LifecycleFinalityMode }`, `PostEffectRefusalRequiresCompensableFinality { member: LifecycleIdentifier, operation: LifecycleOperationKind, refusal_posture: LifecycleRefusalPosture }`, `UnadmittedCrashRepetition { member: LifecycleIdentifier, operation: LifecycleOperationKind, declared_behavior: LifecycleCrashRepetitionBehavior }`, `IncompatibleAuthorizationKindForOperation { operation: LifecycleOperationKind, authorization_kind: LifecycleAuthorizationKind }`, and `MissingRequiredSlotRelation { expected_relation: LifecycleSlotRelation }`.
//!   - Command-slot variants (`refused_input_slot` returning `Some(LifecycleInputSlot::Command)`):
//!     `UnacceptedCommandForm { member: LifecycleIdentifier, actual_form: LifecycleCommandFormDescriptor }` and `CommandSlotFormMismatch { expected_form: LifecycleCommandFormDescriptor, actual_form: LifecycleCommandFormDescriptor }`.
//!   - Authorization-slot and single-use wrapper variants (`refused_input_slot` returning `Some(LifecycleInputSlot::Authorization)`):
//!     `UnacceptedAuthorizationSlotForm { member: LifecycleIdentifier, actual_slot: LifecycleAuthorizationSlotForm }`, `AuthorizationSlotFormMismatch { expected_slot: LifecycleAuthorizationSlotForm, actual_slot: LifecycleAuthorizationSlotForm }`, `UnexpectedSingleUseWrapperForm { actual_single_use_form: SingleUseFormDescriptor }`, `MemoryOnlySingleUseCustodyRefused { custody_class: SecretCustodyClass, actual_single_use_form: SingleUseFormDescriptor }`, and `SingleUseAuthorizationWrapperFormMismatch { expected_single_use_form: SingleUseFormDescriptor, actual_single_use_form: Option<SingleUseFormDescriptor> }`.
//! - Behind `#[cfg(any(test, feature = "test-support"))]`:
//!   - Owned-object `Overrides` (`#[derive(Default)]`) and valid-default `build_*` builders (`LifecycleAcceptanceDepsOverrides`, `build_lifecycle_acceptance_deps`, `LifecycleAcceptanceParamsOverrides`, `build_lifecycle_acceptance_params`, `LifecycleAcceptancePayloadOverrides` typing `pub received_single_use_form: Option<Option<SingleUseFormDescriptor>>` so tests can override to `Some(None)` or `Some(Some(descriptor))` while `None` aligns automatically with `input_forms.authorization_slot`, `build_lifecycle_acceptance_payload`, `LifecycleAcceptedFormsOverrides`, and `build_lifecycle_accepted_forms`) whose zero-override defaults compose a passing `accept_lifecycle` call over [`crate::declaration`] builders.
//!   - Standalone function mock `mock_accept_lifecycle` implementing `LifecycleAcceptanceFn` with zero extra parameters and returning `Ok(build_lifecycle_accepted_forms(LifecycleAcceptedFormsOverrides::default()))`.
//!
//! Branches (`accept_lifecycle`):
//! - `BRANCH-ACCEPT-HOST-PLATFORM-MISMATCH`:
//!   Condition: `params.plan_params.host_platform() != params.declaration.host_platform()`.
//!   Decision: refuses cross-platform lifecycle composition ahead of scope, operation, or slot-form checks so an OS service or lock adapter bound to `Linux`, `MacOs`, or `Windows` is never wired into a stage targeting another host platform.
//!   Dependency: `LifecycleStagePlanParams::host_platform`, `LifecycleMemberDeclaration::host_platform`, and `LifecycleMemberDeclaration::identifier` from [`crate::declaration`].
//!   Outcome: returns `Err(LifecycleCompositionRefusal::HostPlatformMismatch { member: params.declaration.identifier(), declared_platform: params.declaration.host_platform(), requested_platform: params.plan_params.host_platform() })`.
//! - `BRANCH-ACCEPT-UNACCEPTED-PRIVILEGE-SCOPE`:
//!   Condition: host platforms match, and `!params.declaration.accepted_privilege_scopes().contains(&params.plan_params.privilege_scope())`.
//!   Decision: refuses stage plans requesting `SystemElevated` on a `UserPersistent`-only member or `UserPersistent` on a `SystemElevated`-only member when elevation availability and member privilege scope disagree (`SI-06`).
//!   Dependency: `LifecycleMemberDeclaration::accepted_privilege_scopes`, `LifecycleStagePlanParams::privilege_scope`, `LifecycleMemberDeclaration::identifier`, and `BTreeSet::contains`.
//!   Outcome: returns `Err(LifecycleCompositionRefusal::UnacceptedPrivilegeScope { member: params.declaration.identifier(), requested_scope: params.plan_params.privilege_scope() })`.
//! - `BRANCH-ACCEPT-UNACCEPTED-LOCK-SCOPE`:
//!   Condition: host platform and privilege scope are admitted, and `!params.declaration.accepted_lock_scopes().contains(&params.plan_params.lock_scope())`.
//!   Decision: refuses single-instance lock scope (`MachineSingleInstance` or `UserPrincipalSingleInstance`) outside the member's declared `accepted_lock_scopes` set (`IC-03`).
//!   Dependency: `LifecycleMemberDeclaration::accepted_lock_scopes`, `LifecycleStagePlanParams::lock_scope`, `LifecycleMemberDeclaration::identifier`, and `BTreeSet::contains`.
//!   Outcome: returns `Err(LifecycleCompositionRefusal::UnacceptedLockScope { member: params.declaration.identifier(), requested_scope: params.plan_params.lock_scope() })`.
//! - `BRANCH-ACCEPT-UNACCEPTED-PRINCIPAL-FORM`:
//!   Condition: host platform, privilege scope, and lock scope are admitted, and `!params.declaration.accepted_principal_id_forms().contains(&params.plan_params.principal_id_form())`.
//!   Decision: refuses holder principal width (`EvmBytes20` or `ProtocolBytes64` from [`protocol_products::deployment_identity`]) outside the member's `accepted_principal_id_forms` set.
//!   Dependency: `LifecycleMemberDeclaration::accepted_principal_id_forms`, `LifecycleStagePlanParams::principal_id_form`, `LifecycleMemberDeclaration::identifier`, and `BTreeSet::contains`.
//!   Outcome: returns `Err(LifecycleCompositionRefusal::UnacceptedPrincipalIdForm { member: params.declaration.identifier(), requested_form: params.plan_params.principal_id_form() })`.
//! - `BRANCH-ACCEPT-UNACCEPTED-BINARY-ROOT-CODEC`:
//!   Condition: host platform, scopes, and principal form are admitted, and `!params.declaration.accepted_binary_root_codecs().contains(&params.plan_params.binary_root_codec())`.
//!   Decision: refuses daemon binary commitment wire-codec framing (`FieldFrame` or `EvmAbi` from [`protocol_products::merkle_commitment`]) outside the member's `accepted_binary_root_codecs` set.
//!   Dependency: `LifecycleMemberDeclaration::accepted_binary_root_codecs`, `LifecycleStagePlanParams::binary_root_codec`, `LifecycleMemberDeclaration::identifier`, and `BTreeSet::contains`.
//!   Outcome: returns `Err(LifecycleCompositionRefusal::UnacceptedBinaryRootCodec { member: params.declaration.identifier(), requested_codec: params.plan_params.binary_root_codec() })`.
//! - `BRANCH-ACCEPT-UNACCEPTED-OPERATION`:
//!   Condition: host platform, scopes, principal form, and binary-root codec are admitted, and `!params.declaration.accepted_operations().contains(&params.plan_params.operation())`.
//!   Decision: refuses any lock, service, or saga-completion `LifecycleOperationKind` omitted from the member's `accepted_operations` set (including `FinalizeService` or `CompensateService` on a `ResumableOnly` member).
//!   Dependency: `LifecycleMemberDeclaration::accepted_operations`, `LifecycleStagePlanParams::operation`, `LifecycleMemberDeclaration::identifier`, and `BTreeSet::contains`.
//!   Outcome: returns `Err(LifecycleCompositionRefusal::UnacceptedOperation { member: params.declaration.identifier(), requested_operation: params.plan_params.operation() })`.
//! - `BRANCH-ACCEPT-UNACCEPTED-FINALITY-MODE`:
//!   Condition: operation and all scope/form prerequisites are admitted, `params.plan_params.operation().into_narrowing()` is `LifecycleOperationNarrowing::PrimaryMutation(_)`, and `params.plan_params.finality_mode()` is `Some(requested_finality)` where `!params.declaration.accepted_finality_modes().contains(&requested_finality)`.
//!   Decision: exhaustive `match` on `LifecycleOperationKind::into_narrowing` checks `accepted_finality_modes` strictly on `PrimaryMutation` stages (leaving `Inspection` finality-free and admitting `Resumable` `SagaCompletion` finalizer and compensation runs on `CompensableOnly` and `CompensableAndResumable` members alike), refusing `Compensable` primary mutations on `ResumableOnly` members and `Resumable` primary mutations on `CompensableOnly` members.
//!   Dependency: `LifecycleOperationKind::into_narrowing`, `LifecycleStagePlanParams::finality_mode`, `LifecycleMemberDeclaration::accepted_finality_modes`, and `BTreeSet::contains`.
//!   Outcome: returns `Err(LifecycleCompositionRefusal::UnacceptedFinalityMode { member: params.declaration.identifier(), operation: params.plan_params.operation(), requested_finality })`.
//! - `BRANCH-ACCEPT-POST-EFFECT-REFUSAL-REQUIRES-COMPENSABLE`:
//!   Condition: operation and `accepted_finality_modes` membership hold, `params.plan_params.operation().into_narrowing()` is `LifecycleOperationNarrowing::PrimaryMutation(_)`, `params.plan_params.finality_mode() == Some(LifecycleFinalityMode::Resumable)`, and `params.declaration.finality_declaration().refusal_can_follow_own_effect()` is `true`.
//!   Decision: refuses running a primary irreversible mutation as `Resumable` when the member's own refusal can follow its irreversible effect (`MayFollowOwnEffect`), because any stage capable of refusing after its own effect must execute as `Compensable` with both finalizer and compensation wired in the plan (`IC-05`).
//!   Dependency: `LifecycleOperationKind::into_narrowing`, `LifecycleStagePlanParams::finality_mode`, `LifecycleMemberDeclaration::finality_declaration`, `LifecycleFinalityDeclaration::refusal_can_follow_own_effect`, and `LifecycleFinalityDeclaration::refusal_posture`.
//!   Outcome: returns `Err(LifecycleCompositionRefusal::PostEffectRefusalRequiresCompensableFinality { member: params.declaration.identifier(), operation: params.plan_params.operation(), refusal_posture: params.declaration.finality_declaration().refusal_posture() })`.
//! - `BRANCH-ACCEPT-UNADMITTED-CRASH-REPETITION`:
//!   Condition: finality posture holds, `params.declaration.crash_repetition_for_operation(params.plan_params.operation()) == LifecycleCrashRepetitionBehavior::MayRepeatAfterCrash`, and `!params.plan_params.crash_repetition_admitted()`.
//!   Decision: refuses stages that disallow crash repetition for an OS service or lock mutation the member declares as `MayRepeatAfterCrash` across supervisor restarts or lease recovery (`IC-05`, `IC-03`).
//!   Dependency: `LifecycleMemberDeclaration::crash_repetition_for_operation` and `LifecycleStagePlanParams::crash_repetition_admitted`.
//!   Outcome: returns `Err(LifecycleCompositionRefusal::UnadmittedCrashRepetition { member: params.declaration.identifier(), operation: params.plan_params.operation(), declared_behavior: LifecycleCrashRepetitionBehavior::MayRepeatAfterCrash })`.
//! - `BRANCH-ACCEPT-INCOMPATIBLE-AUTHORIZATION-KIND`:
//!   Condition: crash-repetition admission holds, `params.plan_params.authorization_slot()` is `LifecycleAuthorizationSlotForm::Required(auth_form)` with `auth_form.authorization_kind == LifecycleAuthorizationKind::LockLeaseRelease`, and `params.plan_params.operation() != LifecycleOperationKind::ReleaseLock`.
//!   Decision: restricts `LockLeaseRelease` single-use authorizations exclusively to `ReleaseLock` so a lock-release token never authorizes acquiring a lock or installing, mutating, finalizing, or compensating a daemon service.
//!   Dependency: `LifecycleStagePlanParams::authorization_slot` and `LifecycleStagePlanParams::operation`.
//!   Outcome: returns `Err(LifecycleCompositionRefusal::IncompatibleAuthorizationKindForOperation { operation: params.plan_params.operation(), authorization_kind: LifecycleAuthorizationKind::LockLeaseRelease })`.
//! - `BRANCH-ACCEPT-MISSING-REQUIRED-SLOT-RELATION`:
//!   Condition: authorization kind is compatible with the operation, `params.plan_params.authorization_slot()` is `LifecycleAuthorizationSlotForm::Required(_)`, and `params.plan_params.slot_relation()` is `None`.
//!   Decision: requires every two-slot `(Command, Authorization)` stage plan to declare `Some(LifecycleSlotRelation::MatchingPrincipalUnitAndFencingFloor)` so single-use authorizations remain bound to the target command's principal, unit identifier, and fencing-token floor.
//!   Dependency: `LifecycleStagePlanParams::authorization_slot` and `LifecycleStagePlanParams::slot_relation`.
//!   Outcome: returns `Err(LifecycleCompositionRefusal::MissingRequiredSlotRelation { expected_relation: LifecycleSlotRelation::MatchingPrincipalUnitAndFencingFloor })`.
//! - `BRANCH-ACCEPT-UNACCEPTED-COMMAND-FORM`:
//!   Condition: declaration and stage-plan constraints hold, and `!params.declaration.accepted_command_forms().contains(&payload.input_forms.command_form)`.
//!   Decision: refuses upstream-computed or received command form descriptors outside the selected member's `accepted_command_forms` set ahead of decoding (`refused_input_slot` reporting `Some(LifecycleInputSlot::Command)`).
//!   Dependency: `LifecycleMemberDeclaration::accepted_command_forms`, `LifecycleMemberDeclaration::identifier`, and `BTreeSet::contains`.
//!   Outcome: returns `Err(LifecycleCompositionRefusal::UnacceptedCommandForm { member: params.declaration.identifier(), actual_form: payload.input_forms.command_form })`.
//! - `BRANCH-ACCEPT-COMMAND-SLOT-MISMATCH`:
//!   Condition: `payload.input_forms.command_form` lies in `params.declaration.accepted_command_forms()`, and `payload.input_forms.command_form != params.plan_params.expected_command_form()`.
//!   Decision: refuses command form descriptors that the member admits in general yet disagree with the stage's planned `expected_command_form()` (`SingleInstanceLock` vs `DaemonService`, scope, principal width, or binary-root codec).
//!   Dependency: `LifecycleStagePlanParams::expected_command_form`.
//!   Outcome: returns `Err(LifecycleCompositionRefusal::CommandSlotFormMismatch { expected_form: params.plan_params.expected_command_form(), actual_form: payload.input_forms.command_form })`.
//! - `BRANCH-ACCEPT-UNACCEPTED-AUTHORIZATION-SLOT-FORM`:
//!   Condition: command slot matches, and `!params.declaration.accepted_authorization_slots().contains(&payload.input_forms.authorization_slot)`.
//!   Decision: refuses upstream-computed or received authorization slot forms outside the selected member's `accepted_authorization_slots` set ahead of decoding (`refused_input_slot` reporting `Some(LifecycleInputSlot::Authorization)`).
//!   Dependency: `LifecycleMemberDeclaration::accepted_authorization_slots`, `LifecycleMemberDeclaration::identifier`, and `BTreeSet::contains`.
//!   Outcome: returns `Err(LifecycleCompositionRefusal::UnacceptedAuthorizationSlotForm { member: params.declaration.identifier(), actual_slot: payload.input_forms.authorization_slot })`.
//! - `BRANCH-ACCEPT-AUTHORIZATION-SLOT-MISMATCH`:
//!   Condition: `payload.input_forms.authorization_slot` lies in `params.declaration.accepted_authorization_slots()`, and `payload.input_forms.authorization_slot != params.plan_params.authorization_slot()`.
//!   Decision: refuses absent required authorizations (`Absent` when `Required`), unexpected authorizations (`Required` when `Absent`), or mismatched authorization-kind, scope, or principal descriptors against `params.plan_params.authorization_slot()`.
//!   Dependency: `LifecycleStagePlanParams::authorization_slot`.
//!   Outcome: returns `Err(LifecycleCompositionRefusal::AuthorizationSlotFormMismatch { expected_slot: params.plan_params.authorization_slot(), actual_slot: payload.input_forms.authorization_slot })`.
//! - `BRANCH-ACCEPT-UNEXPECTED-SINGLE-USE-WRAPPER-FORM`:
//!   Condition: command and authorization slot forms match, `payload.input_forms.authorization_slot` is `LifecycleAuthorizationSlotForm::Absent`, and `payload.received_single_use_form` is `Some(actual_single_use_form)`.
//!   Decision: refuses any extraneous `SingleUseFormDescriptor` presented when the stage's authorization slot is `Absent`.
//!   Dependency: none.
//!   Outcome: returns `Err(LifecycleCompositionRefusal::UnexpectedSingleUseWrapperForm { actual_single_use_form })`.
//! - `BRANCH-ACCEPT-MEMORY-ONLY-SINGLE-USE-CUSTODY-REFUSED`:
//!   Condition: command and authorization slot forms match, `payload.input_forms.authorization_slot` is `LifecycleAuthorizationSlotForm::Required(_)`, and `payload.received_single_use_form` is `Some(actual_single_use_form)` where `actual_single_use_form.custody_class() == Some(SecretCustodyClass::MemoryOnly)`.
//!   Decision: refuses memory-only secret single-use wrappers (`SecretCustodyClass::MemoryOnly` from [`boundary_wrappers::secret_wrapper`]) ahead of `SingleUseCommitMode::DurableStoreCustody` so memory-only secrets never enter durable idempotency store persistence.
//!   Dependency: `SingleUseFormDescriptor::custody_class` from [`boundary_wrappers::single_use_wrapper`].
//!   Outcome: returns `Err(LifecycleCompositionRefusal::MemoryOnlySingleUseCustodyRefused { custody_class: SecretCustodyClass::MemoryOnly, actual_single_use_form })`.
//! - `BRANCH-ACCEPT-SINGLE-USE-WRAPPER-FORM-MISMATCH`:
//!   Condition: command and authorization slot forms match, `payload.input_forms.authorization_slot` is `LifecycleAuthorizationSlotForm::Required(auth_form)`, any present `payload.received_single_use_form` does not carry `SecretCustodyClass::MemoryOnly`, and `payload.received_single_use_form != Some(auth_form.single_use_form_descriptor())`.
//!   Decision: refuses absent (`None`) or mismatched (`Some(other)`) `SingleUseFormDescriptor` wrappers failing `auth_form.single_use_form_descriptor()` (`PublicSingleUseMaterialKind::PresenceConfirmationNonce` of exact `138`- or `182`-byte width from [`boundary_wrappers::single_use_wrapper`]) ahead of receipt decoding without consuming any single-use input.
//!   Dependency: `LifecycleAuthorizationFormDescriptor::single_use_form_descriptor` from [`crate::declaration`].
//!   Outcome: returns `Err(LifecycleCompositionRefusal::SingleUseAuthorizationWrapperFormMismatch { expected_single_use_form: auth_form.single_use_form_descriptor(), actual_single_use_form: payload.received_single_use_form })`.
//! - `BRANCH-ACCEPT-ADMITTED`:
//!   Condition: all declaration, platform, privilege-scope, lock-scope, principal-width, binary-root-codec, operation, `Compensable`/`Resumable` finality, post-effect refusal posture, crash-repetition, cross-slot authorization-kind and `MatchingPrincipalUnitAndFencingFloor` relation, command-slot, authorization-slot, and single-use wrapper custody and descriptor checks pass.
//!   Decision: computes `LifecycleAcceptedForms` projecting target-gated `suite_id_form`, `binary_root_codec`, and `binary_root_form`, single-use custody fields (`Some(SingleUseCommitMode::DurableStoreCustody)` and `Some(MatchingPrincipalUnitAndFencingFloor)` when `Required`, `None` when `Absent`), infallible `stage_finality` via `LifecycleFinalityDeclaration::new` (`None` on `Inspection`), `requires_compensation_and_finalizer`, `crash_repetition_behavior`, `admitted_execution_scopes`, `settled_output_slot_custody`, `computed_outcome_form`, and `inherited_output_fields`.
//!   Dependency: `LifecycleOperationKind::into_narrowing`, `LifecycleOperationKind::target_kind`, `LifecycleSagaCompletionOperation::required_execution_scope`, `LifecycleFinalityMode::requires_compensation_and_finalizer`, `LifecycleFinalityDeclaration::new`, `LifecycleCommandFormDescriptor::suite_id_form`, `LifecycleCommandFormDescriptor::binary_root_form`, `LifecycleAuthorizationFormDescriptor::single_use_form_descriptor`, `SingleUseFormDescriptor::custody_class`, `LifecycleMemberDeclaration::crash_repetition_for_operation`, `LifecycleStagePlanParams::computed_outcome_form`, and `LifecycleOutcomeFormDescriptor::inherited_fields`.
//!   Outcome: returns `Ok(LifecycleAcceptedForms)`.
//!
//! Branches (`LifecycleCompositionRefusal::refused_input_slot`):
//! - `BRANCH-REFUSAL-SLOT-COMMAND`:
//!   Condition: `self` is `UnacceptedCommandForm { .. }` or `CommandSlotFormMismatch { .. }`.
//!   Decision: exhaustive `match` classifies command-slot descriptor refusals under `LifecycleInputSlot::Command` from [`crate::declaration`] so `crate::call` and OS lifecycle adapters attribute pre-decode receipt form refusals to the command slot without holding slot names as text.
//!   Dependency: none.
//!   Outcome: returns `Some(LifecycleInputSlot::Command)`.
//! - `BRANCH-REFUSAL-SLOT-AUTHORIZATION`:
//!   Condition: `self` is `UnacceptedAuthorizationSlotForm { .. }`, `AuthorizationSlotFormMismatch { .. }`, `UnexpectedSingleUseWrapperForm { .. }`, `MemoryOnlySingleUseCustodyRefused { .. }`, or `SingleUseAuthorizationWrapperFormMismatch { .. }`.
//!   Decision: exhaustive `match` classifies authorization-slot and single-use wrapper descriptor refusals under `LifecycleInputSlot::Authorization` from [`crate::declaration`].
//!   Dependency: none.
//!   Outcome: returns `Some(LifecycleInputSlot::Authorization)`.
//! - `BRANCH-REFUSAL-SLOT-DECLARATION-OR-PLAN`:
//!   Condition: `self` is `HostPlatformMismatch { .. }`, `UnacceptedPrivilegeScope { .. }`, `UnacceptedLockScope { .. }`, `UnacceptedPrincipalIdForm { .. }`, `UnacceptedBinaryRootCodec { .. }`, `UnacceptedOperation { .. }`, `UnacceptedFinalityMode { .. }`, `PostEffectRefusalRequiresCompensableFinality { .. }`, `UnadmittedCrashRepetition { .. }`, `IncompatibleAuthorizationKindForOperation { .. }`, or `MissingRequiredSlotRelation { .. }`.
//!   Decision: exhaustive `match` identifies declaration and stage-plan composition refusals preceding per-slot input receipt matching.
//!   Dependency: none.
//!   Outcome: returns `None`.
//!
//! Branches (`LifecycleCompositionRefusal::fmt` for `std::fmt::Display` and `LifecycleCompositionRefusal::source` for `std::error::Error`):
//! - `BRANCH-REFUSAL-DISPLAY-SECRET-FREE`:
//!   Condition: any `LifecycleCompositionRefusal` variant is formatted via `std::fmt::Display`.
//!   Decision: exhaustive `match` formats a deterministic secret-free diagnostic message from canonical identifier `.name()` spellings and form-descriptor summaries alone, reading zero raw secret or payload bytes.
//!   Dependency: `LifecycleIdentifier::name`, `LifecycleHostPlatform::name`, `LifecyclePrivilegeScope::name`, `LifecycleLockScope::name`, `LifecycleOperationKind::name`, `LifecycleFinalityMode::name`, `LifecycleRefusalPosture::name`, `LifecycleCrashRepetitionBehavior::name`, `LifecycleAuthorizationKind::name`, `LifecycleSlotRelation::name`, `PrincipalIdFormDescriptor::name`, `MerkleCodecKind::name`, `SecretCustodyClass::name`, `SingleUseFormDescriptor::fmt`, and `std::fmt::Formatter::write_fmt`.
//!   Outcome: writes the secret-free diagnostic message and returns `std::fmt::Result`.
//! - `BRANCH-REFUSAL-ERROR-SOURCE-NONE`:
//!   Condition: `std::error::Error::source` is queried on any `LifecycleCompositionRefusal` variant.
//!   Decision: reports zero underlying callee error cause because every composition refusal originates directly in `lifecycle_port::acceptance` over closed descriptors and declarations.
//!   Dependency: none.
//!   Outcome: returns `None`.

mod evaluate;
mod interface;
#[cfg(any(test, feature = "test-support"))]
mod mock;
mod refusal;

#[cfg(test)]
mod test;
#[cfg(test)]
mod test_admitted_and_refusal;
#[cfg(test)]
mod test_finality_refusals;
#[cfg(test)]
mod test_plan_refusals;
#[cfg(test)]
mod test_refusal_diagnostics;
#[cfg(test)]
mod test_slot_and_single_use;

pub use self::evaluate::accept_lifecycle;
pub use self::interface::{
    LifecycleAcceptanceDeps, LifecycleAcceptanceFn, LifecycleAcceptanceParams,
    LifecycleAcceptancePayload, LifecycleAcceptanceReturn, LifecycleAcceptedForms,
    LifecycleCompositionRefusal,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock::{
    LifecycleAcceptanceDepsOverrides, LifecycleAcceptanceParamsOverrides,
    LifecycleAcceptancePayloadOverrides, LifecycleAcceptedFormsOverrides,
    build_lifecycle_acceptance_deps, build_lifecycle_acceptance_params,
    build_lifecycle_acceptance_payload, build_lifecycle_accepted_forms, mock_accept_lifecycle,
};
