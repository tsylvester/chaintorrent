//! Package-manager redirect scope, backup-policy, and `compensable` finality acceptance function over [`crate::declaration`], [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`boundary_wrappers::idempotency_primitives`], [`protocol_products::deployment_identity`], and [`protocol_products::merkle_commitment`].
//!
//! This pure deterministic acceptance folder of `redirect-port` sits between [`crate::declaration`] and the runtime entrypoints (`call`, `reconcile`, `port_substitute`, `adapter-redirect-npm`, and `plan-orchestrator`) with zero OS or process-boundary dependencies.
//! Given a borrowed `RedirectMemberDeclaration`, stage `RedirectStagePlanParams`, an optional `ExecutionIdempotencyScopeKind` from [`boundary_wrappers::idempotency_primitives`], and `RedirectInputSlotForms` from [`crate::declaration`], `accept_redirect` validates `Compensable` finality, saga hook wiring, crash-repetition compatibility, and execution-key scope admission ahead of slot-descriptor checks.
//! It verifies member capability-set membership (`RedirectScope`, `RedirectTargetBindingKind`, `RedirectBackupPolicy`, `PrincipalIdFormDescriptor` from [`protocol_products::deployment_identity`], and `CommitmentSchemeId` plus `MerkleCodecKind` from [`protocol_products::merkle_commitment`]), operation-governed consent descriptors, `SingleUseFormDescriptor` ([`boundary_wrappers::single_use_wrapper`]) and `SecretCustodyClass` ([`boundary_wrappers::secret_wrapper`]) presence-nonce byte bounds, and `RedirectBackupSnapshotForm` lifecycle and field-inheritance relations, returning `RedirectOutputSlotForms` or `RedirectCompositionRefusal` directly without consuming single-use inputs or reading host filesystem state.
//!
//! Requirements:
//! - `IC-05`
//! - `SI-07`
//! - `IC-06`
//!
//! Architectural surface and owned types:
//! - Standalone acceptance signature and entrypoint (`accept_redirect(deps: &RedirectAcceptanceDeps, params: RedirectAcceptanceParams<'_>, payload: RedirectInputSlotForms) -> RedirectAcceptanceReturn`):
//!   - `RedirectAcceptanceDeps` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, omitting production `Default`): zero-field unit struct supplying the standalone `deps` slot with zero collaborator handles because acceptance is a deterministic in-memory check over declarations, plan parameters, and form descriptors alone.
//!   - `RedirectAcceptanceParams<'a>` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`; `pub declaration: &'a RedirectMemberDeclaration`, `pub plan_params: RedirectStagePlanParams`, `pub execution_scope: Option<ExecutionIdempotencyScopeKind>`): borrows `&'a RedirectMemberDeclaration` from [`crate::declaration`] so pre-run DAG folding and runtime pre-decode receipt checks avoid cloning `BTreeSet` capability tables, and carries an optional `ExecutionIdempotencyScopeKind` from [`boundary_wrappers::idempotency_primitives`] (`Some(scope_kind)` when checking keyed DAG wiring or runtime `RedirectExecutionPayload` receipt scopes; `None` when checking unkeyed stage descriptors).
//!   - `RedirectAcceptanceReturn` (`Result<RedirectOutputSlotForms, RedirectCompositionRefusal>`) and `RedirectAcceptanceFn` (`fn(&RedirectAcceptanceDeps, RedirectAcceptanceParams<'_>, RedirectInputSlotForms) -> RedirectAcceptanceReturn`), returning `RedirectOutputSlotForms` from [`crate::declaration`] or `RedirectCompositionRefusal` directly with zero per-function return wrapper.
//! - Closed root-descriptor slot identifier `RedirectRootFormSlot` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; `AppliedConfig`, `TargetDirectory`):
//!   Declares `ALL: [Self; 2]` in strictly ascending derived `Ord` and nonzero `u8` `tag` order (`1_u8`, `2_u8`, reserving `0_u8` so zeroed bytes never alias a valid slot), total canonical spelling `const fn name(self) -> &'static str` (`"applied_config"`, `"target_directory"`), and `const fn tag(self) -> u8`, distinguishing `RedirectScopeForm::applied_config_root_form` from `RedirectScopedBindingForm::directory_root_form()` without raw text fields or shared variant prefixes/suffixes.
//! - Owned composite refusal-detail structs (`Clone`, `Debug`, `PartialEq`, `Eq`, `Send + Sync + 'static`, zero `Arc` or `Rc`), each carried behind `Box<...>` on `RedirectCompositionRefusal` so `std::mem::size_of::<RedirectCompositionRefusal>() < 128` bytes (`16` bytes on `64`-bit targets) and `clippy::large_enum_variant` plus `clippy::result_large_err` pass without suppression:
//!   - `RedirectUnacceptedScope` (`pub member: RedirectIdentifier`, `pub requested_scope: RedirectScope`, `pub accepted_scopes: BTreeSet<RedirectScope>`).
//!   - `RedirectUnacceptedBackupPolicy` (`pub member: RedirectIdentifier`, `pub requested_backup_policy: RedirectBackupPolicy`, `pub accepted_backup_policies: BTreeSet<RedirectBackupPolicy>`).
//!   - `RedirectUnacceptedTargetBinding` (`pub member: RedirectIdentifier`, `pub scope: RedirectScope`, `pub requested_target_binding: RedirectTargetBindingKind`, `pub accepted_target_bindings: BTreeSet<RedirectTargetBindingKind>`).
//!   - `RedirectUnacceptedPrincipalForm` (`pub member: RedirectIdentifier`, `pub requested_principal_form: PrincipalIdFormDescriptor` from [`protocol_products::deployment_identity`], `pub accepted_principal_forms: BTreeSet<PrincipalIdFormDescriptor>`).
//!   - `RedirectUnacceptedCommitmentScheme` (`pub member: RedirectIdentifier`, `pub slot: RedirectRootFormSlot`, `pub requested_scheme: CommitmentSchemeId` from [`protocol_products::merkle_commitment`], `pub accepted_schemes: BTreeSet<CommitmentSchemeId>`).
//!   - `RedirectUnacceptedMerkleCodec` (`pub member: RedirectIdentifier`, `pub slot: RedirectRootFormSlot`, `pub requested_codec: MerkleCodecKind` from [`protocol_products::merkle_commitment`], `pub accepted_codecs: BTreeSet<MerkleCodecKind>`).
//!   - `RedirectConsentOperationMismatch` (`pub member: RedirectIdentifier`, `pub relation: RedirectCrossSlotRelation`, `pub operation: RedirectOperationKind`, `pub consent_form: RedirectConsentSlotForm`).
//!   - `RedirectPresenceNonceBoundsMismatch` (`pub member: RedirectIdentifier`, `pub received_descriptor: SingleUseFormDescriptor` from [`boundary_wrappers::single_use_wrapper`], `pub received_custody_class: Option<SecretCustodyClass>` from [`boundary_wrappers::secret_wrapper`], `pub declared_min_bytes: RedirectPresenceNonceLength`, `pub declared_max_bytes: RedirectPresenceNonceLength`).
//!   - `RedirectUnexpectedPriorSnapshot` (`pub member: RedirectIdentifier`, `pub relation: RedirectCrossSlotRelation`, `pub operation: RedirectOperationKind`, `pub prior_snapshot: RedirectBackupSnapshotForm`).
//!   - `RedirectPriorSnapshotMismatch` (`pub member: RedirectIdentifier`, `pub relation: RedirectCrossSlotRelation`, `pub scope_target: RedirectScopeForm`, `pub prior_snapshot: RedirectBackupSnapshotForm`).
//! - Distinct pre-run and pre-decode composition refusal `RedirectCompositionRefusal` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`, separate from runtime family `RedirectError`, holding zero `Arc` or `Rc` handles and zero raw secret bytes, with `std::mem::size_of::<RedirectCompositionRefusal>() < 128` bytes and `const fn member(&self) -> RedirectIdentifier`):
//!   - Inline finality, wiring, repetition, and scope variants: `FinalityModeMismatch { member: RedirectIdentifier, declared_finality: RedirectFinalityMode, requested_finality: RedirectFinalityMode }`, `MissingCompensationWiring { member: RedirectIdentifier, finality_mode: RedirectFinalityMode }`, `MissingFinalizerWiring { member: RedirectIdentifier, finality_mode: RedirectFinalityMode }`, `CrashRepetitionDisallowed { member: RedirectIdentifier, declared_mode: RedirectCrashRepetitionMode }`, and `DisallowedExecutionScope { member: RedirectIdentifier, operation: RedirectOperationKind, scope_kind: ExecutionIdempotencyScopeKind }`.
//!   - Inline cross-slot scalar mismatch variants: `ScopeTargetScopeMismatch { member: RedirectIdentifier, relation: RedirectCrossSlotRelation, planned_scope: RedirectScope, input_scope: RedirectScope }`, `ScopeTargetBackupPolicyMismatch { member: RedirectIdentifier, relation: RedirectCrossSlotRelation, planned_backup_policy: RedirectBackupPolicy, input_backup_policy: RedirectBackupPolicy }`, `MissingPriorSnapshotForTransition { member: RedirectIdentifier, relation: RedirectCrossSlotRelation, operation: RedirectOperationKind }`, and `DisallowedPriorSnapshotLifecycle { member: RedirectIdentifier, operation: RedirectOperationKind, lifecycle_state: RedirectSnapshotLifecycleState }`.
//!   - Boxed composite-state variants: `UnacceptedScope(Box<RedirectUnacceptedScope>)`, `UnacceptedBackupPolicy(Box<RedirectUnacceptedBackupPolicy>)`, `UnacceptedTargetBinding(Box<RedirectUnacceptedTargetBinding>)`, `UnacceptedPrincipalForm(Box<RedirectUnacceptedPrincipalForm>)`, `UnacceptedCommitmentScheme(Box<RedirectUnacceptedCommitmentScheme>)`, `UnacceptedMerkleCodec(Box<RedirectUnacceptedMerkleCodec>)`, `ConsentFormOperationDisallowed(Box<RedirectConsentOperationMismatch>)`, `PresenceNonceBoundsExceeded(Box<RedirectPresenceNonceBoundsMismatch>)`, `UnexpectedPriorSnapshotOnApply(Box<RedirectUnexpectedPriorSnapshot>)`, and `PriorSnapshotScopeTargetMismatch(Box<RedirectPriorSnapshotMismatch>)`.
//! - Behind `#[cfg(any(test, feature = "test-support"))]`: `<Type>Overrides` (`#[derive(Default)]`) and `build_<type>` builders for `RedirectAcceptanceDeps`, `RedirectAcceptanceParams<'a>` (taking handed `declaration: &'a RedirectMemberDeclaration` ahead of `RedirectAcceptanceParamsOverrides`), and every owned composite refusal-detail struct (`RedirectUnacceptedScope`, `RedirectUnacceptedBackupPolicy`, `RedirectUnacceptedTargetBinding`, `RedirectUnacceptedPrincipalForm`, `RedirectUnacceptedCommitmentScheme`, `RedirectUnacceptedMerkleCodec`, `RedirectConsentOperationMismatch`, `RedirectPresenceNonceBoundsMismatch`, `RedirectUnexpectedPriorSnapshot`, and `RedirectPriorSnapshotMismatch`), with zero enum builders on `RedirectRootFormSlot` or `RedirectCompositionRefusal`, plus `mock_accept_redirect` matching `RedirectAcceptanceFn` with zero extra parameters.
//!
//! Branches (`RedirectRootFormSlot` canonical `Ord`, `ALL`, `name`, and `tag`):
//! - `BRANCH-ROOT-FORM-SLOT-ORDER-SPELLING-AND-TAG`: Condition: `RedirectRootFormSlot::ALL` (`[AppliedConfig, TargetDirectory]`) is inspected across adjacent pairs, `BTreeSet` insertion, `name()`, and `tag()`.
//!   Decision: derived `Ord` orders `AppliedConfig` (`"applied_config"`, `1_u8`) strictly ahead of `TargetDirectory` (`"target_directory"`, `2_u8`), matching `ALL` and `BTreeSet` iteration order with nonzero framing tags.
//!   Dependency: `Ord::cmp`, `RedirectRootFormSlot::name`, and `RedirectRootFormSlot::tag`.
//!   Outcome: `ALL` and `BTreeSet` iteration orders match identically with canonical static spellings and strictly ascending nonzero `u8` tags.
//!
//! Branches (`accept_redirect`):
//! - `BRANCH-ACCEPT-FINALITY-MODE-MISMATCH`: Condition: `params.plan_params.finality_mode != params.declaration.finality_mode()`.
//!   Decision: rejects stage plan parameters requesting `Resumable` or `Terminal` finality against the member's declared `RedirectFinalityMode::Compensable` finality ahead of wiring and slot-descriptor checks.
//!   Dependency: `RedirectMemberDeclaration::identifier` and `RedirectMemberDeclaration::finality_mode` from [`crate::declaration`].
//!   Outcome: returns `Err(RedirectCompositionRefusal::FinalityModeMismatch { member, declared_finality, requested_finality })`.
//! - `BRANCH-ACCEPT-MISSING-COMPENSATION-WIRING`: Condition: `params.plan_params.finality_mode == params.declaration.finality_mode()`, `params.declaration.finality_mode().requires_compensation_and_finalizer()` is `true`, and `!params.plan_params.compensation_wired`.
//!   Decision: refuses admitting a `Compensable` package-manager redirect stage lacking a wired compensating `CompensateRestore` hook in the plan DAG.
//!   Dependency: `RedirectMemberDeclaration::identifier`, `RedirectMemberDeclaration::finality_mode`, and `RedirectFinalityMode::requires_compensation_and_finalizer` from [`crate::declaration`].
//!   Outcome: returns `Err(RedirectCompositionRefusal::MissingCompensationWiring { member, finality_mode })`.
//! - `BRANCH-ACCEPT-MISSING-FINALIZER-WIRING`: Condition: `params.plan_params.finality_mode == params.declaration.finality_mode()`, `params.declaration.finality_mode().requires_compensation_and_finalizer()` is `true`, `params.plan_params.compensation_wired` is `true`, and `!params.plan_params.finalizer_wired`.
//!   Decision: refuses admitting a `Compensable` package-manager redirect stage lacking a wired `FinalizeRedirect` finalizer hook in the plan DAG.
//!   Dependency: `RedirectMemberDeclaration::identifier`, `RedirectMemberDeclaration::finality_mode`, and `RedirectFinalityMode::requires_compensation_and_finalizer` from [`crate::declaration`].
//!   Outcome: returns `Err(RedirectCompositionRefusal::MissingFinalizerWiring { member, finality_mode })`.
//! - `BRANCH-ACCEPT-CRASH-REPETITION-DISALLOWED`: Condition: finality and saga wiring checks pass, `params.declaration.crash_repetition_mode() == RedirectCrashRepetitionMode::MayRepeatAfterCrash`, and `!params.plan_params.allow_crash_repetition`.
//!   Decision: refuses stage composition when the member declares `MayRepeatAfterCrash` crash-repetition behavior while the stage plan forbids post-crash repetition.
//!   Dependency: `RedirectMemberDeclaration::identifier` and `RedirectMemberDeclaration::crash_repetition_mode` from [`crate::declaration`].
//!   Outcome: returns `Err(RedirectCompositionRefusal::CrashRepetitionDisallowed { member, declared_mode: RedirectCrashRepetitionMode::MayRepeatAfterCrash })`.
//! - `BRANCH-ACCEPT-DISALLOWED-EXECUTION-SCOPE`: Condition: finality, wiring, and crash-repetition checks pass, `params.execution_scope` is `Some(scope_kind)`, and `!params.plan_params.operation.admits_execution_scope(scope_kind)` (`(BackupAndApply, SagaCompensation | SagaFinalizer)`, `(CompensateRestore, SagaFinalizer)`, or `(FinalizeRedirect, StageExecution | SagaCompensation)`).
//!   Decision: delegates operation-to-key scope admission to `RedirectOperationKind::admits_execution_scope` over `ExecutionIdempotencyScopeKind` from [`boundary_wrappers::idempotency_primitives`] and fails closed on incompatible execution scope kinds.
//!   Dependency: `RedirectMemberDeclaration::identifier` and `RedirectOperationKind::admits_execution_scope` from [`crate::declaration`].
//!   Outcome: returns `Err(RedirectCompositionRefusal::DisallowedExecutionScope { member, operation: params.plan_params.operation, scope_kind })`.
//! - `BRANCH-ACCEPT-UNACCEPTED-SCOPE`: Condition: finality, wiring, crash-repetition, and execution-scope checks pass, and `!params.declaration.accepted_scopes().contains(&params.plan_params.scope)`.
//!   Decision: rejects a requested `RedirectScope` (`User`, `Project`, `Workspace`, `Proxy`, or `CustomRegistry`) outside the member declaration's ordered `accepted_scopes` set.
//!   Dependency: `RedirectMemberDeclaration::identifier`, `RedirectMemberDeclaration::accepted_scopes` from [`crate::declaration`], and `BTreeSet::contains`.
//!   Outcome: returns `Err(RedirectCompositionRefusal::UnacceptedScope(Box::new(RedirectUnacceptedScope { member, requested_scope: params.plan_params.scope, accepted_scopes })))`.
//! - `BRANCH-ACCEPT-UNACCEPTED-BACKUP-POLICY`: Condition: `params.plan_params.scope` is accepted by `params.declaration`, and `!params.declaration.accepted_backup_policies().contains(&params.plan_params.backup_policy)`.
//!   Decision: rejects a requested `RedirectBackupPolicy` (`FailClosedOnConfigDrift` or `ForceRestoreFromSnapshotOnDrift`) outside the member declaration's ordered `accepted_backup_policies` set.
//!   Dependency: `RedirectMemberDeclaration::identifier`, `RedirectMemberDeclaration::accepted_backup_policies` from [`crate::declaration`], and `BTreeSet::contains`.
//!   Outcome: returns `Err(RedirectCompositionRefusal::UnacceptedBackupPolicy(Box::new(RedirectUnacceptedBackupPolicy { member, requested_backup_policy: params.plan_params.backup_policy, accepted_backup_policies })))`.
//! - `BRANCH-ACCEPT-SCOPE-TARGET-SCOPE-MISMATCH`: Condition: `params.plan_params.scope` and `params.plan_params.backup_policy` are accepted by `params.declaration`, and `payload.scope_target.scoped_binding.scope() != params.plan_params.scope`.
//!   Decision: enforces `RedirectCrossSlotRelation::ScopeTargetMatchesPlanParams` between `payload.scope_target.scoped_binding.scope()` and `params.plan_params.scope`.
//!   Dependency: `RedirectMemberDeclaration::identifier` and `RedirectScopedBindingForm::scope` from [`crate::declaration`].
//!   Outcome: returns `Err(RedirectCompositionRefusal::ScopeTargetScopeMismatch { member, relation: RedirectCrossSlotRelation::ScopeTargetMatchesPlanParams, planned_scope: params.plan_params.scope, input_scope: payload.scope_target.scoped_binding.scope() })`.
//! - `BRANCH-ACCEPT-SCOPE-TARGET-BACKUP-POLICY-MISMATCH`: Condition: `payload.scope_target.scoped_binding.scope() == params.plan_params.scope`, and `payload.scope_target.backup_policy != params.plan_params.backup_policy`.
//!   Decision: enforces `RedirectCrossSlotRelation::ScopeTargetMatchesPlanParams` between `payload.scope_target.backup_policy` and `params.plan_params.backup_policy`.
//!   Dependency: `RedirectMemberDeclaration::identifier` from [`crate::declaration`].
//!   Outcome: returns `Err(RedirectCompositionRefusal::ScopeTargetBackupPolicyMismatch { member, relation: RedirectCrossSlotRelation::ScopeTargetMatchesPlanParams, planned_backup_policy: params.plan_params.backup_policy, input_backup_policy: payload.scope_target.backup_policy })`.
//! - `BRANCH-ACCEPT-UNACCEPTED-TARGET-BINDING`: Condition: `ScopeTargetMatchesPlanParams` holds, and `!params.declaration.accepted_target_bindings().contains(&payload.scope_target.scoped_binding.target_binding_kind())`.
//!   Decision: rejects a `RedirectTargetBindingKind` (`UserConfig` or `DirectoryRootCommitted`) outside the member declaration's ordered `accepted_target_bindings` set (such as `ProxyDirectory` or `CustomRegistryDirectory` against a `UserConfig`-only member declaration).
//!   Dependency: `RedirectMemberDeclaration::identifier`, `RedirectMemberDeclaration::accepted_target_bindings`, `RedirectScopedBindingForm::scope`, `RedirectScopedBindingForm::target_binding_kind` from [`crate::declaration`], and `BTreeSet::contains`.
//!   Outcome: returns `Err(RedirectCompositionRefusal::UnacceptedTargetBinding(Box::new(RedirectUnacceptedTargetBinding { member, scope, requested_target_binding, accepted_target_bindings })))`.
//! - `BRANCH-ACCEPT-UNACCEPTED-PRINCIPAL-FORM`: Condition: target-binding admission holds, and `!params.declaration.accepted_principal_forms().contains(&payload.scope_target.principal_form)`.
//!   Decision: rejects a control-principal `PrincipalIdFormDescriptor` ([`protocol_products::deployment_identity`]) outside the member declaration's ordered `accepted_principal_forms` set.
//!   Dependency: `RedirectMemberDeclaration::identifier`, `RedirectMemberDeclaration::accepted_principal_forms` from [`crate::declaration`], and `BTreeSet::contains`.
//!   Outcome: returns `Err(RedirectCompositionRefusal::UnacceptedPrincipalForm(Box::new(RedirectUnacceptedPrincipalForm { member, requested_principal_form: payload.scope_target.principal_form, accepted_principal_forms })))`.
//! - `BRANCH-ACCEPT-UNACCEPTED-COMMITMENT-SCHEME`: Condition: principal-form admission holds, and `payload.scope_target.applied_config_root_form.scheme_id()` (`RedirectRootFormSlot::AppliedConfig`) or a present `directory_root_form.scheme_id()` from `payload.scope_target.scoped_binding.directory_root_form()` (`RedirectRootFormSlot::TargetDirectory`) is absent from `params.declaration.accepted_commitment_schemes()`.
//!   Decision: evaluates `RedirectPresentRootForm::scheme_id` (`CommitmentSchemeId` from [`protocol_products::merkle_commitment`]) on `RedirectRootFormSlot::AppliedConfig` ahead of any `RedirectRootFormSlot::TargetDirectory` root descriptor against `accepted_commitment_schemes`.
//!   Dependency: `RedirectMemberDeclaration::identifier`, `RedirectMemberDeclaration::accepted_commitment_schemes`, `RedirectScopedBindingForm::directory_root_form`, `RedirectPresentRootForm::scheme_id` from [`crate::declaration`], and `BTreeSet::contains`.
//!   Outcome: returns `Err(RedirectCompositionRefusal::UnacceptedCommitmentScheme(Box::new(RedirectUnacceptedCommitmentScheme { member, slot, requested_scheme, accepted_schemes })))`.
//! - `BRANCH-ACCEPT-UNACCEPTED-MERKLE-CODEC`: Condition: commitment-scheme admission holds across `AppliedConfig` and any `TargetDirectory` root descriptor, and `payload.scope_target.applied_config_root_form.codec_kind()` (`RedirectRootFormSlot::AppliedConfig`) or a present `directory_root_form.codec_kind()` (`RedirectRootFormSlot::TargetDirectory`) is absent from `params.declaration.accepted_merkle_codecs()`.
//!   Decision: evaluates `RedirectPresentRootForm::codec_kind` (`MerkleCodecKind` from [`protocol_products::merkle_commitment`]) on `RedirectRootFormSlot::AppliedConfig` ahead of any `RedirectRootFormSlot::TargetDirectory` root descriptor against `accepted_merkle_codecs`.
//!   Dependency: `RedirectMemberDeclaration::identifier`, `RedirectMemberDeclaration::accepted_merkle_codecs`, `RedirectScopedBindingForm::directory_root_form`, `RedirectPresentRootForm::codec_kind` from [`crate::declaration`], and `BTreeSet::contains`.
//!   Outcome: returns `Err(RedirectCompositionRefusal::UnacceptedMerkleCodec(Box::new(RedirectUnacceptedMerkleCodec { member, slot, requested_codec, accepted_codecs })))`.
//! - `BRANCH-ACCEPT-CONSENT-FORM-OPERATION-DISALLOWED`: Condition: `scope_target` descriptor checks pass, and `payload.consent_nonce.validate_for_operation(params.plan_params.operation)` returns `Err(_)` (`(SagaGoverned, BackupAndApply)` or `(PresenceConfirmed { .. }, FinalizeRedirect)`).
//!   Decision: enforces `RedirectCrossSlotRelation::ConsentSlotMatchesOperation` via `RedirectConsentSlotForm::validate_for_operation` so forward package-manager redirects require explicit `PresenceConfirmed` user consent while saga finalization refuses unexpected single-use presence tokens.
//!   Dependency: `RedirectMemberDeclaration::identifier` and `RedirectConsentSlotForm::validate_for_operation` from [`crate::declaration`].
//!   Outcome: returns `Err(RedirectCompositionRefusal::ConsentFormOperationDisallowed(Box::new(RedirectConsentOperationMismatch { member, relation: RedirectCrossSlotRelation::ConsentSlotMatchesOperation, operation: params.plan_params.operation, consent_form: payload.consent_nonce })))`.
//! - `BRANCH-ACCEPT-PRESENCE-NONCE-BOUNDS-EXCEEDED`: Condition: `payload.consent_nonce` is admitted for `params.plan_params.operation` as `RedirectConsentSlotForm::PresenceConfirmed { nonce_length }`, and `nonce_length < params.declaration.min_presence_nonce_bytes()` or `nonce_length > params.declaration.max_presence_nonce_bytes()`.
//!   Decision: projects `nonce_length.into_single_use_form_descriptor()` (`SingleUseFormDescriptor` from [`boundary_wrappers::single_use_wrapper`]) and `received_descriptor.custody_class()` (`Option<SecretCustodyClass>` from [`boundary_wrappers::secret_wrapper`]) and refuses single-use presence-confirmation nonce byte widths outside the member declaration's `[min_presence_nonce_bytes, max_presence_nonce_bytes]` range.
//!   Dependency: `RedirectMemberDeclaration::identifier`, `RedirectMemberDeclaration::min_presence_nonce_bytes`, `RedirectMemberDeclaration::max_presence_nonce_bytes`, `RedirectPresenceNonceLength::into_single_use_form_descriptor` from [`crate::declaration`], and `SingleUseFormDescriptor::custody_class` from [`boundary_wrappers::single_use_wrapper`].
//!   Outcome: returns `Err(RedirectCompositionRefusal::PresenceNonceBoundsExceeded(Box::new(RedirectPresenceNonceBoundsMismatch { member, received_descriptor, received_custody_class, declared_min_bytes, declared_max_bytes })))`.
//! - `BRANCH-ACCEPT-UNEXPECTED-PRIOR-SNAPSHOT-ON-APPLY`: Condition: consent-slot validation passes, `params.plan_params.operation == RedirectOperationKind::BackupAndApply`, and `payload.prior_snapshot` is `Some(prior_snapshot)`.
//!   Decision: enforces `RedirectCrossSlotRelation::PriorSnapshotMatchesScopeTarget` on forward `BackupAndApply` by refusing a pre-populated `prior_snapshot` slot descriptor because `BackupAndApply` captures a fresh pre-mutation baseline rather than transitioning an existing snapshot.
//!   Dependency: `RedirectMemberDeclaration::identifier` from [`crate::declaration`].
//!   Outcome: returns `Err(RedirectCompositionRefusal::UnexpectedPriorSnapshotOnApply(Box::new(RedirectUnexpectedPriorSnapshot { member, relation: RedirectCrossSlotRelation::PriorSnapshotMatchesScopeTarget, operation: RedirectOperationKind::BackupAndApply, prior_snapshot })))`.
//! - `BRANCH-ACCEPT-MISSING-PRIOR-SNAPSHOT-FOR-TRANSITION`: Condition: consent-slot validation passes, `params.plan_params.operation` is `RedirectOperationKind::CompensateRestore` or `RedirectOperationKind::FinalizeRedirect`, and `payload.prior_snapshot` is `None`.
//!   Decision: enforces `RedirectCrossSlotRelation::PriorSnapshotMatchesScopeTarget` by refusing restore or finalizer transitions that omit a `RedirectBackupSnapshotForm` input slot.
//!   Dependency: `RedirectMemberDeclaration::identifier` from [`crate::declaration`].
//!   Outcome: returns `Err(RedirectCompositionRefusal::MissingPriorSnapshotForTransition { member, relation: RedirectCrossSlotRelation::PriorSnapshotMatchesScopeTarget, operation: params.plan_params.operation })`.
//! - `BRANCH-ACCEPT-DISALLOWED-PRIOR-SNAPSHOT-LIFECYCLE`: Condition: consent-slot validation passes, `payload.prior_snapshot` is `Some(prior_snapshot)`, and `(params.plan_params.operation, prior_snapshot.lifecycle_state)` is `(CompensateRestore, CompensatedRestored)` or `(FinalizeRedirect, CompensatedRestored | FinalizedActive)`.
//!   Decision: enforces `compensable` snapshot lifecycle preconditions — admitting `ProvisionalApplied` and `FinalizedActive` on `CompensateRestore` (covering unattended saga compensation as well as explicit user revert and uninstall) while admitting `ProvisionalApplied` alone on `FinalizeRedirect`.
//!   Dependency: `RedirectMemberDeclaration::identifier` from [`crate::declaration`].
//!   Outcome: returns `Err(RedirectCompositionRefusal::DisallowedPriorSnapshotLifecycle { member, operation: params.plan_params.operation, lifecycle_state: prior_snapshot.lifecycle_state })`.
//! - `BRANCH-ACCEPT-PRIOR-SNAPSHOT-SCOPE-TARGET-MISMATCH`: Condition: `params.plan_params.operation` is `CompensateRestore` or `FinalizeRedirect`, `payload.prior_snapshot` is `Some(prior_snapshot)` with an admitted `lifecycle_state`, and any inherited field of `prior_snapshot` (`member`, `scoped_binding`, `backup_policy`, `principal_form`, or `config_root_form`) differs from the corresponding field of `payload.scope_target` (`member`, `scoped_binding`, `backup_policy`, `principal_form`, or `applied_config_root_form`).
//!   Decision: enforces `RedirectCrossSlotRelation::PriorSnapshotMatchesScopeTarget` across every `RedirectSnapshotInheritedField` so restore and finalizer transitions never cross package-manager members, redirect scopes, committed directory roots, backup policies, authorizing principal forms, or configuration Merkle commitment forms.
//!   Dependency: `RedirectMemberDeclaration::identifier` from [`crate::declaration`].
//!   Outcome: returns `Err(RedirectCompositionRefusal::PriorSnapshotScopeTargetMismatch(Box::new(RedirectPriorSnapshotMismatch { member, relation: RedirectCrossSlotRelation::PriorSnapshotMatchesScopeTarget, scope_target: payload.scope_target, prior_snapshot })))`.
//! - `BRANCH-ACCEPT-VALID-EMIT-OUTPUT-FORMS`: Condition: all finality, compensation/finalizer wiring, crash-repetition, execution-scope, member capability-set, consent-slot, presence-nonce bound, and prior-snapshot lifecycle/inheritance checks succeed (on `BackupAndApply` with bounded `PresenceConfirmed` consent and `prior_snapshot == None`, on `CompensateRestore` with `SagaGoverned` or bounded `PresenceConfirmed` consent and matching `ProvisionalApplied` or `FinalizedActive` `prior_snapshot`, or on `FinalizeRedirect` with `SagaGoverned` consent and matching `ProvisionalApplied` `prior_snapshot`).
//!   Decision: computes deterministic output form descriptors and complete `snapshot_inheritance` mappings (`RedirectInputSlot::ScopeTarget` on `BackupAndApply`; `RedirectInputSlot::PriorSnapshot` on `CompensateRestore` and `FinalizeRedirect`) via `RedirectOutputSlotForms::from_validated_slots`.
//!   Dependency: `RedirectOutputSlotForms::from_validated_slots` from [`crate::declaration`].
//!   Outcome: returns `Ok(RedirectOutputSlotForms)` directly with zero per-function return wrapper and zero consumed single-use inputs.
//!
//! Branches (`RedirectCompositionRefusal::member`, `std::fmt::Display`, `std::error::Error::source`, and bounded stack size):
//! - `BRANCH-REFUSAL-MEMBER-DISPLAY-SOURCE-AND-SIZE`: Condition: any closed `RedirectCompositionRefusal` variant is inspected via `RedirectCompositionRefusal::member(&self)`, formatted via `std::fmt::Display`, queried via `std::error::Error::source`, or measured via `std::mem::size_of::<RedirectCompositionRefusal>()`.
//!   Decision: exhaustive `match` extracts the refusing `RedirectIdentifier`, formats a secret-free diagnostic message from canonical `.name()` spellings (`RedirectIdentifier::name`, `RedirectScope::name`, `RedirectBackupPolicy::name`, `RedirectOperationKind::name`, `RedirectFinalityMode::name`, `RedirectCrashRepetitionMode::name`, `RedirectTargetBindingKind::name`, `RedirectCrossSlotRelation::name`, `RedirectSnapshotLifecycleState::name`, `RedirectRootFormSlot::name`, `ExecutionIdempotencyScopeKind::name`, `PrincipalIdFormDescriptor::name`, `CommitmentSchemeId::name`, `MerkleCodecKind::name`, `SecretCustodyClass::name`, and `SingleUseFormDescriptor` `Display`) and numeric byte bounds without `Debug` formatting or raw secret bytes, returns `None` from `Error::source`, and keeps `std::mem::size_of::<RedirectCompositionRefusal>() < 128` bytes by boxing every composite-state variant payload.
//!   Dependency: local and upstream closed-set `name()` methods, `SingleUseFormDescriptor::fmt` from [`boundary_wrappers::single_use_wrapper`], and `std::fmt::Formatter::write_fmt`.
//!   Outcome: returns the refusing `RedirectIdentifier`, writes a secret-free `Display` message, returns `None` from `Error::source`, and satisfies `std::mem::size_of::<RedirectCompositionRefusal>() < 128` bytes without lint suppression.

mod checks;
mod interface;
#[cfg(any(test, feature = "test-support"))]
mod mock;
mod refusal_fmt;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_capability_refusals;
#[cfg(test)]
mod test_consent_and_snapshot_refusals;
#[cfg(test)]
mod test_plan_and_capability_refusals;

use crate::declaration::{
    RedirectInputSlotForms, RedirectOutputSlotForms, RedirectOutputSlotFormsParams,
};

pub use self::interface::{
    RedirectAcceptanceDeps, RedirectAcceptanceFn, RedirectAcceptanceParams,
    RedirectAcceptanceReturn, RedirectCompositionRefusal, RedirectConsentOperationMismatch,
    RedirectPresenceNonceBoundsMismatch, RedirectPriorSnapshotMismatch, RedirectRootFormSlot,
    RedirectUnacceptedBackupPolicy, RedirectUnacceptedCommitmentScheme,
    RedirectUnacceptedMerkleCodec, RedirectUnacceptedPrincipalForm, RedirectUnacceptedScope,
    RedirectUnacceptedTargetBinding, RedirectUnexpectedPriorSnapshot,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock::{
    RedirectAcceptanceDepsOverrides, RedirectAcceptanceParamsOverrides,
    RedirectConsentOperationMismatchOverrides, RedirectPresenceNonceBoundsMismatchOverrides,
    RedirectPriorSnapshotMismatchOverrides, RedirectUnacceptedBackupPolicyOverrides,
    RedirectUnacceptedCommitmentSchemeOverrides, RedirectUnacceptedMerkleCodecOverrides,
    RedirectUnacceptedPrincipalFormOverrides, RedirectUnacceptedScopeOverrides,
    RedirectUnacceptedTargetBindingOverrides, RedirectUnexpectedPriorSnapshotOverrides,
    build_redirect_acceptance_deps, build_redirect_acceptance_params,
    build_redirect_consent_operation_mismatch, build_redirect_presence_nonce_bounds_mismatch,
    build_redirect_prior_snapshot_mismatch, build_redirect_unaccepted_backup_policy,
    build_redirect_unaccepted_commitment_scheme, build_redirect_unaccepted_merkle_codec,
    build_redirect_unaccepted_principal_form, build_redirect_unaccepted_scope,
    build_redirect_unaccepted_target_binding, build_redirect_unexpected_prior_snapshot,
    mock_accept_redirect,
};

/// Validates redirect finality, saga wiring, execution-scope admission, capability sets, consent slots, and prior-snapshot relations, returning [`RedirectOutputSlotForms`] or [`RedirectCompositionRefusal`] directly (`IC-05`, `SI-07`, `IC-06`).
///
/// # Examples
///
/// ```
/// // Covers: IC-05, SI-07, IC-06, BRANCH-ACCEPT-VALID-EMIT-OUTPUT-FORMS
/// // Contract: accept_redirect validates plan parameters and input slot forms against a borrowed RedirectMemberDeclaration and returns RedirectOutputSlotForms directly.
/// // Arrange: default compensable declaration, BackupAndApply plan params, StageExecution scope, matching Project scope_target, PresenceConfirmed consent, and no prior_snapshot.
/// // Act: call accept_redirect(&deps, params, payload).
/// // Assert: returns Ok with ProvisionalApplied lifecycle_state and ScopeTarget snapshot inheritance.
/// use std::collections::BTreeSet;
///
/// use boundary_wrappers::idempotency_primitives::ExecutionIdempotencyScopeKind;
/// use protocol_products::deployment_identity::PrincipalIdFormDescriptor;
/// use protocol_products::merkle_commitment::{CommitmentSchemeId, MerkleCodecKind};
/// use redirect_port::acceptance::{
///     RedirectAcceptanceDeps, RedirectAcceptanceParams, accept_redirect,
/// };
/// use redirect_port::declaration::{
///     MAX_PRESENCE_CONFIRMATION_NONCE_BYTES, MIN_PRESENCE_CONFIRMATION_NONCE_BYTES,
///     RedirectBackupPolicy, RedirectConsentSlotForm, RedirectCrashRepetitionMode,
///     RedirectCrossSlotRelation, RedirectFinalityMode, RedirectIdentifier,
///     RedirectInnerSelectionPosture, RedirectInputSlot, RedirectInputSlotForms,
///     RedirectLoopbackPort, RedirectLoopbackPortConstructorParams, RedirectMemberDeclaration,
///     RedirectMemberDeclarationParams, RedirectOperationKind, RedirectPresenceNonceLength,
///     RedirectPresenceNonceLengthParams, RedirectPresentRootForm, RedirectScope, RedirectScopeForm,
///     RedirectScopedBindingForm, RedirectSnapshotInheritedField, RedirectSnapshotLifecycleState,
///     RedirectStagePlanParams, RedirectTargetBindingKind,
/// };
///
/// // Arrange
/// let declaration = RedirectMemberDeclaration::try_new(RedirectMemberDeclarationParams {
///     identifier: RedirectIdentifier::Npm,
///     accepted_scopes: RedirectScope::ALL.into_iter().collect::<BTreeSet<_>>(),
///     accepted_target_bindings: RedirectTargetBindingKind::ALL.into_iter().collect(),
///     accepted_backup_policies: RedirectBackupPolicy::ALL.into_iter().collect(),
///     accepted_principal_forms: PrincipalIdFormDescriptor::ALL.into_iter().collect(),
///     accepted_commitment_schemes: CommitmentSchemeId::ALL.into_iter().collect(),
///     accepted_merkle_codecs: MerkleCodecKind::ALL.into_iter().collect(),
///     accepted_operations: RedirectOperationKind::ALL.into_iter().collect(),
///     required_relations: RedirectCrossSlotRelation::ALL.into_iter().collect(),
///     min_presence_nonce_bytes: RedirectPresenceNonceLength::try_new(
///         RedirectPresenceNonceLengthParams {
///             declared_byte_length: MIN_PRESENCE_CONFIRMATION_NONCE_BYTES,
///         },
///     )?,
///     max_presence_nonce_bytes: RedirectPresenceNonceLength::try_new(
///         RedirectPresenceNonceLengthParams {
///             declared_byte_length: MAX_PRESENCE_CONFIRMATION_NONCE_BYTES,
///         },
///     )?,
///     inner_selection_posture: RedirectInnerSelectionPosture::None,
///     performs_irreversible_effect: true,
///     finality_mode: RedirectFinalityMode::Compensable,
///     crash_repetition_mode: RedirectCrashRepetitionMode::IdempotentByRecordedIdentity,
///     can_raise_post_admission_refusal: true,
///     post_effect_refusal_possible: true,
/// })?;
/// let root_form = RedirectPresentRootForm::PlaintextPublicCtMerkle512 {
///     codec_kind: MerkleCodecKind::FieldFrame,
/// };
/// let deps = RedirectAcceptanceDeps;
/// let params = RedirectAcceptanceParams {
///     declaration: &declaration,
///     plan_params: RedirectStagePlanParams {
///         operation: RedirectOperationKind::BackupAndApply,
///         scope: RedirectScope::Project,
///         backup_policy: RedirectBackupPolicy::FailClosedOnConfigDrift,
///         finality_mode: RedirectFinalityMode::Compensable,
///         compensation_wired: true,
///         finalizer_wired: true,
///         allow_crash_repetition: false,
///         loopback_port: RedirectLoopbackPort::try_new(RedirectLoopbackPortConstructorParams {
///             port: 4_873,
///         })?,
///     },
///     execution_scope: Some(ExecutionIdempotencyScopeKind::StageExecution),
/// };
/// let payload = RedirectInputSlotForms {
///     scope_target: RedirectScopeForm {
///         member: RedirectIdentifier::Npm,
///         scoped_binding: RedirectScopedBindingForm::Project {
///             directory_root_form: root_form,
///         },
///         backup_policy: RedirectBackupPolicy::FailClosedOnConfigDrift,
///         principal_form: PrincipalIdFormDescriptor::EvmBytes20,
///         applied_config_root_form: root_form,
///     },
///     consent_nonce: RedirectConsentSlotForm::PresenceConfirmed {
///         nonce_length: RedirectPresenceNonceLength::try_new(RedirectPresenceNonceLengthParams {
///             declared_byte_length: 32,
///         })?,
///     },
///     prior_snapshot: None,
/// };
///
/// // Act
/// let output = accept_redirect(&deps, params, payload)?;
///
/// // Assert
/// assert_eq!(
///     output.backup_snapshot_form.lifecycle_state,
///     RedirectSnapshotLifecycleState::ProvisionalApplied
/// );
/// assert_eq!(
///     output
///         .snapshot_inheritance
///         .get(&RedirectSnapshotInheritedField::ConfigRootForm),
///     Some(&RedirectInputSlot::ScopeTarget)
/// );
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub fn accept_redirect(
    _deps: &RedirectAcceptanceDeps,
    params: RedirectAcceptanceParams<'_>,
    payload: RedirectInputSlotForms,
) -> RedirectAcceptanceReturn {
    self::checks::check_plan_wiring_and_execution_scope(params)?;
    self::checks::check_scope_target_and_capabilities(params, payload.scope_target)?;
    self::checks::check_consent_and_prior_snapshot(params, payload)?;
    Ok(RedirectOutputSlotForms::from_validated_slots(
        RedirectOutputSlotFormsParams {
            operation: params.plan_params.operation,
            scope_form: payload.scope_target,
        },
    ))
}
